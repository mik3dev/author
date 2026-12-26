import { randomUUID } from 'node:crypto';
import { Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { inTransaction, PG_POOL } from '../db/pool.js';
import { newOpaque, sha256Hex } from '../opaque.js';

export interface SsoSession {
  sid: string;
  userId: string;
  authTimeMs: number;
  amr: string[];
  /** Good only for replacing a temporary password. */
  restricted: boolean;
}

/** The user was disabled, or their password replaced, since the login read them. */
export class SessionRefused extends UnauthorizedException {}

// Enough to choose a password; a temporary one is known to somebody else.
const RESTRICTED_MS = 15 * 60_000;
const AMR = ['pwd'];

/**
 * Used codes stay: they are how a replay is detected. Always sessions first, then codes, so that
 * two requests ending the same session cannot deadlock.
 */
async function endWhere(client: PoolClient, column: 'sid' | 'user_id', id: string): Promise<void> {
  await client.query(`DELETE FROM sso_sessions WHERE ${column} = $1`, [id]);
  await client.query(`DELETE FROM authorization_codes WHERE ${column} = $1 AND used_at IS NULL`, [
    id,
  ]);
}

/**
 * Ends the session of the browser's previous cookie. Returns its sid when it was the same user's,
 * so that a later logout still reaches what was issued under it. An expired session counts too.
 */
async function endPrevious(
  client: PoolClient,
  userId: string,
  cookieValue: string,
): Promise<string | undefined> {
  const { rows } = await client.query<{ sid: string; userId: string }>(
    'DELETE FROM sso_sessions WHERE cookie_hash = $1 RETURNING sid, user_id AS "userId"',
    [sha256Hex(cookieValue)],
  );
  const [previous] = rows;
  if (previous === undefined) return undefined;
  if (previous.userId === userId) return previous.sid;
  await endWhere(client, 'sid', previous.sid);
  return undefined;
}

/** The browser sessions of this server: an opaque cookie, stored as its hash. */
@Injectable()
export class SsoService {
  constructor(
    @Inject(PG_POOL) private readonly pool: Pool,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'ttl'>,
  ) {}

  /** The live session of an enabled user. Never a restricted one. */
  find(cookieValue: string | undefined): Promise<SsoSession | undefined> {
    return this.lookUp(cookieValue, false);
  }

  /** Only for the page that replaces a temporary password: this is not a signed-in user. */
  findRestricted(cookieValue: string | undefined): Promise<SsoSession | undefined> {
    return this.lookUp(cookieValue, true);
  }

  /**
   * Starts a session with a new cookie, in place of the one of the `previous` cookie.
   * Throws `SessionRefused` for a disabled user, and when `restricted` does not match whether the
   * password is temporary: then the password that was checked is not the current one.
   */
  async start(
    userId: string,
    { previous, restricted = false }: { previous?: string; restricted?: boolean },
  ): Promise<{ cookieValue: string; session: SsoSession }> {
    const cookieValue = newOpaque();
    const session = await inTransaction(this.pool, async client => {
      // The lock makes a racing "disable" or "reset password" wait for this session, and end it; or
      // makes this wait for them, and then find no row.
      const { rowCount } = await client.query(
        `SELECT FROM users WHERE id = $1 AND NOT disabled AND must_change_password = $2
         FOR SHARE`,
        [userId, restricted],
      );
      if (rowCount === 0) return undefined;
      const kept = previous === undefined ? undefined : await endPrevious(client, userId, previous);
      return this.insert(client, sha256Hex(cookieValue), {
        sid: kept ?? randomUUID(),
        userId,
        authTimeMs: Date.now(),
        amr: AMR,
        restricted,
      });
    });
    if (session === undefined) throw new SessionRefused();
    return { cookieValue, session };
  }

  end(sid: string): Promise<void> {
    return inTransaction(this.pool, client => endWhere(client, 'sid', sid));
  }

  endAllForUser(userId: string): Promise<void> {
    return inTransaction(this.pool, client => endWhere(client, 'user_id', userId));
  }

  private async insert(
    client: PoolClient,
    cookieHash: string,
    session: SsoSession,
  ): Promise<SsoSession> {
    const { sid, userId, authTimeMs, amr, restricted } = session;
    const lifetimeMs = restricted ? RESTRICTED_MS : this.config.ttl.ssoSec * 1000;
    await client.query(
      `INSERT INTO sso_sessions
         (sid, cookie_hash, user_id, auth_time_ms, amr, restricted, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [sid, cookieHash, userId, authTimeMs, amr, restricted, authTimeMs + lifetimeMs],
    );
    return session;
  }

  private async lookUp(
    cookieValue: string | undefined,
    restricted: boolean,
  ): Promise<SsoSession | undefined> {
    if (cookieValue === undefined) return undefined;
    const { rows } = await this.pool.query<SsoSession>(
      `SELECT s.sid, s.user_id AS "userId", s.auth_time_ms AS "authTimeMs", s.amr, s.restricted
         FROM sso_sessions s JOIN users u ON u.id = s.user_id
        WHERE s.cookie_hash = $1 AND s.expires_at > $2 AND s.restricted = $3 AND NOT u.disabled`,
      [sha256Hex(cookieValue), Date.now(), restricted],
    );
    return rows[0];
  }
}
