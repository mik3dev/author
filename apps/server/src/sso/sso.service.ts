import { randomUUID } from 'node:crypto';
import { ConflictException, Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { inTransaction, PG_POOL } from '../db/pool.js';
import { newOpaque, sha256Hex } from '../opaque.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';

export interface SsoSession {
  sid: string;
  userId: string;
  authTimeMs: number;
  amr: string[];
  /** Good only for replacing a temporary password. */
  restricted: boolean;
}

/** A session that only replaces the temporary password it was opened with. */
export interface RestrictedSession extends SsoSession {
  /** SHA-256 of the stored hash of that password. */
  credentialHash: string;
}

/** Whose session it was. */
export interface EndedSession {
  userId: string;
}

interface StartOptions {
  /** The stored hash that the login verified, or just wrote. */
  passwordHash: string;
  previous?: string;
  restricted?: boolean;
}

/** The user was disabled, or their password replaced, since the login read them. */
export class SessionRefused extends UnauthorizedException {}

/** The session to keep was ended, renewed or restricted by another request, or has expired. */
export class SessionChanged extends ConflictException {}

// Enough to choose a password; a temporary one is known to somebody else.
const RESTRICTED_MS = 15 * 60_000;
const AMR = ['pwd'];
const COLUMNS = `s.sid, s.user_id AS "userId", s.auth_time_ms AS "authTimeMs", s.amr, s.restricted`;

/**
 * Ends sessions with what was issued under them, all or nothing. Used codes stay: they are how a
 * replay is detected. Always sessions first, then refresh tokens, then codes, so that two requests
 * ending the same session cannot deadlock. An exchange that is storing its refresh token meanwhile
 * looks for the session afterwards (`AuthorizationFlow.stillHolds`).
 */
async function endWhere(
  client: PoolClient,
  column: 'sid' | 'user_id',
  id: string,
  revokeRefreshTokens: () => Promise<void>,
  keptSid: string | null = null,
): Promise<void> {
  await client.query(`DELETE FROM sso_sessions WHERE ${column} = $1 AND sid IS DISTINCT FROM $2`, [
    id,
    keptSid,
  ]);
  await revokeRefreshTokens();
  await client.query(`DELETE FROM authorization_codes WHERE ${column} = $1 AND used_at IS NULL`, [
    id,
  ]);
}

/**
 * A new sid for a session that goes on, with its cookie. So whatever is being issued under the old
 * one finds no session and is refused, like after a logout. Not DELETE and INSERT: see `insert`.
 * Throws when there is no such live, full session any more: going on would end every other session of
 * the user and keep nothing.
 */
async function renewSid(client: PoolClient, userId: string, sid: string): Promise<string> {
  const renewed = randomUUID();
  // Only one that still opens something: it may have expired, or a login in the same browser may
  // have restricted it, while the new password was being hashed.
  const { rowCount } = await client.query(
    `UPDATE sso_sessions SET sid = $3
      WHERE sid = $1 AND user_id = $2 AND NOT restricted AND expires_at > $4`,
    [sid, userId, renewed, Date.now()],
  );
  if (rowCount !== 1) throw new SessionChanged();
  return renewed;
}

/** The browser sessions of this server: an opaque cookie, stored as its hash. */
@Injectable()
export class SsoService {
  constructor(
    @Inject(PG_POOL) private readonly pool: Pool,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'ttl'>,
    private readonly refreshTokens: PgRefreshTokenStore,
  ) {}

  /** The live session of an enabled user. Never a restricted one. */
  find(cookieValue: string | undefined): Promise<SsoSession | undefined> {
    return this.lookUp<SsoSession>(cookieValue, false, COLUMNS);
  }

  /** Nobody is signed in with it, but what was issued under it may be alive, and it leads there. */
  async hasExpired(cookieValue: string | undefined): Promise<boolean> {
    if (cookieValue === undefined) return false;
    const { rowCount } = await this.pool.query(
      `SELECT FROM sso_sessions WHERE cookie_hash = $1 AND expires_at <= $2 AND NOT restricted`,
      [sha256Hex(cookieValue), Date.now()],
    );
    return rowCount === 1;
  }

  /** Only for the page that replaces a temporary password: this is not a signed-in user. */
  findRestricted(cookieValue: string | undefined): Promise<RestrictedSession | undefined> {
    const columns = `${COLUMNS}, s.credential_hash AS "credentialHash"`;
    return this.lookUp<RestrictedSession>(cookieValue, true, columns);
  }

  /**
   * Starts a session with a new cookie, in place of the one of the `previous` cookie.
   * Throws `SessionRefused` for a disabled user, when `passwordHash` is not the stored one any more,
   * and when `restricted` does not match whether the password is temporary. The last one does not
   * notice a temporary password replaced by another temporary one: `passwordHash` does.
   */
  async start(
    userId: string,
    { passwordHash, previous, restricted = false }: StartOptions,
  ): Promise<{ cookieValue: string; session: SsoSession }> {
    const cookieValue = newOpaque();
    const session = await inTransaction(this.pool, async client => {
      // The lock makes a racing "disable" or "reset password" wait for this session, and end it; or
      // makes this wait for them, and then find no row.
      const { rowCount } = await client.query(
        `SELECT FROM users
          WHERE id = $1 AND NOT disabled AND must_change_password = $2 AND password_hash = $3
            FOR SHARE`,
        [userId, restricted, passwordHash],
      );
      if (rowCount === 0) return undefined;
      const kept =
        previous === undefined ? undefined : await this.endPrevious(client, userId, previous);
      const started: SsoSession = {
        sid: kept ?? randomUUID(),
        userId,
        authTimeMs: Date.now(),
        amr: AMR,
        restricted,
      };
      await this.insert(client, started, {
        cookieHash: sha256Hex(cookieValue),
        credentialHash: restricted ? sha256Hex(passwordHash) : null,
      });
      return started;
    });
    if (session === undefined) throw new SessionRefused();
    return { cookieValue, session };
  }

  /**
   * Whether the session is still good. Then neither it nor its user can change until the transaction
   * of `client` ends: who ends or disables them waits. The user first, like `start`.
   */
  async hold(
    client: PoolClient,
    { sid, userId }: Pick<SsoSession, 'sid' | 'userId'>,
  ): Promise<boolean> {
    const user = await client.query('SELECT FROM users WHERE id = $1 AND NOT disabled FOR SHARE', [
      userId,
    ]);
    if (user.rowCount === 0) return false;
    const session = await client.query(
      `SELECT FROM sso_sessions
        WHERE sid = $1 AND user_id = $2 AND NOT restricted AND expires_at > $3
          FOR SHARE`,
      [sid, userId, Date.now()],
    );
    return session.rowCount === 1;
  }

  /**
   * Ends the session of the cookie, with every refresh token issued under it, in all apps. Also an
   * expired or restricted one, because those tokens may live longer. Undefined when there is none.
   */
  end(cookieValue: string | undefined): Promise<EndedSession | undefined> {
    return this.endIf(cookieValue, () => true);
  }

  /** The same, for an app that knows the sid: only if it is still that of the session. */
  endHinted(cookieValue: string | undefined, sid: string): Promise<EndedSession | undefined> {
    return this.endIf(cookieValue, current => current === sid);
  }

  /**
   * With every refresh token of the user, also those that outlived their session, and every unused
   * code. With `db`, as part of its transaction. The session `keptSid` stays, under a new sid, and
   * nothing that was issued under it.
   */
  endAllForUser(userId: string, db?: PoolClient, keptSid?: string): Promise<void> {
    const run = async (client: PoolClient): Promise<void> => {
      // The user first, like `start`: a login that is starting commits, and its session ends too.
      await client.query('SELECT FROM users WHERE id = $1 FOR NO KEY UPDATE', [userId]);
      const kept = keptSid === undefined ? null : await renewSid(client, userId, keptSid);
      const revoke = () => this.refreshTokens.revokeSubject(userId, client);
      await endWhere(client, 'user_id', userId, revoke, kept);
    };
    return db === undefined ? inTransaction(this.pool, run) : run(db);
  }

  private async endIf(
    cookieValue: string | undefined,
    condition: (sid: string) => boolean,
  ): Promise<EndedSession | undefined> {
    if (cookieValue === undefined) return undefined;
    return inTransaction(this.pool, async client => {
      const session = await this.lockByCookie(client, sha256Hex(cookieValue));
      if (session === undefined || !condition(session.sid)) return undefined;
      await this.endOne(client, session.sid);
      return { userId: session.userId };
    });
  }

  /**
   * The session that the cookie opened when this was called, as it is once nobody else is changing
   * it. Meanwhile a reset of the user's own password may have given it another sid, or a new login in
   * the same browser another cookie: the one that is left finds it. With both changed, nothing does.
   */
  // ponytail: a cookie that a login replaced before this was called finds nothing either, so a logout
  // sent from a second tab at that moment ends nothing. The way out: keep the hash of the previous
  // cookie on the row, and look for it too.
  private async lockByCookie(
    client: PoolClient,
    cookieHash: string,
  ): Promise<Pick<SsoSession, 'sid' | 'userId'> | undefined> {
    const before = await client.query<{ sid: string }>(
      'SELECT sid FROM sso_sessions WHERE cookie_hash = $1',
      [cookieHash],
    );
    if (before.rows[0] === undefined) return undefined;
    const { rows } = await client.query<Pick<SsoSession, 'sid' | 'userId'>>(
      `SELECT sid, user_id AS "userId"
         FROM sso_sessions WHERE cookie_hash = $1 OR sid = $2
          FOR UPDATE`,
      [cookieHash, before.rows[0].sid],
    );
    return rows[0];
  }

  private endOne(client: PoolClient, sid: string): Promise<void> {
    return endWhere(client, 'sid', sid, () => this.refreshTokens.revokeBySid(sid, client));
  }

  /**
   * Ends the session of the browser's previous cookie, if it is another user's. Returns the sid of
   * the same user's, locked for `insert` to write over: so a later logout still reaches what was
   * issued under it. An expired session counts too.
   */
  private async endPrevious(
    client: PoolClient,
    userId: string,
    cookieValue: string,
  ): Promise<string | undefined> {
    const { rows } = await client.query<{ sid: string; userId: string }>(
      'SELECT sid, user_id AS "userId" FROM sso_sessions WHERE cookie_hash = $1 FOR UPDATE',
      [sha256Hex(cookieValue)],
    );
    const [previous] = rows;
    if (previous === undefined) return undefined;
    if (previous.userId === userId) return previous.sid;
    await this.endOne(client, previous.sid);
    return undefined;
  }

  /**
   * Also writes over the row of a `sid` that goes on. Not DELETE and INSERT: whoever waits for the
   * row, to end or to hold the session, goes on with its new version, and would miss a new row.
   */
  private async insert(
    client: PoolClient,
    { sid, userId, authTimeMs, amr, restricted }: SsoSession,
    { cookieHash, credentialHash }: { cookieHash: string; credentialHash: string | null },
  ): Promise<void> {
    const lifetimeMs = restricted ? RESTRICTED_MS : this.config.ttl.ssoSec * 1000;
    await client.query(
      `INSERT INTO sso_sessions
         (sid, cookie_hash, user_id, auth_time_ms, amr, restricted, credential_hash, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       ON CONFLICT (sid) DO UPDATE SET
         cookie_hash = EXCLUDED.cookie_hash,
         auth_time_ms = EXCLUDED.auth_time_ms,
         amr = EXCLUDED.amr,
         restricted = EXCLUDED.restricted,
         credential_hash = EXCLUDED.credential_hash,
         expires_at = EXCLUDED.expires_at`,
      [
        sid,
        cookieHash,
        userId,
        authTimeMs,
        amr,
        restricted,
        credentialHash,
        authTimeMs + lifetimeMs,
      ],
    );
  }

  private async lookUp<T extends SsoSession>(
    cookieValue: string | undefined,
    restricted: boolean,
    columns: string,
  ): Promise<T | undefined> {
    if (cookieValue === undefined) return undefined;
    const { rows } = await this.pool.query<T>(
      `SELECT ${columns}
         FROM sso_sessions s JOIN users u ON u.id = s.user_id
        WHERE s.cookie_hash = $1 AND s.expires_at > $2 AND s.restricted = $3 AND NOT u.disabled`,
      [sha256Hex(cookieValue), Date.now(), restricted],
    );
    return rows[0];
  }
}
