import { randomUUID } from 'node:crypto';
import { ConflictException, Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import type { AppRecord } from '../apps/apps.repository.js';
import type { Actor } from '../audit/audit-event.js';
import { recordEvent } from '../audit/record.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { changeMany, inTransaction, PG_POOL } from '../db/pool.js';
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

/** What else the row of a session has. */
interface StoredWith {
  browserId: string;
  cookieHash: string;
  previousCookieHash: string | null;
  credentialHash: string | null;
}

/** The session of an administrator who resets their own password: it goes on with a new cookie. */
export interface KeptSession {
  sid: string;
  /** The cookie that the request came with. */
  cookieValue: string;
  newCookieValue: string;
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
  /** The full session that follows a new password. Only for its event. */
  afterPasswordChange?: boolean;
}

/** The app that asked for a logout. */
type AskingApp = Pick<AppRecord, 'clientId'>;

/**
 * The sessions of one browser. A login form sent twice over a session of the same user makes two,
 * both with a cookie that works, because nobody knows which one the browser keeps.
 */
interface BrowserSessions {
  id: string;
  userId: string;
  sids: string[];
  /** The one that the cookie opens. None when a login replaced that cookie. */
  currentSid: string | undefined;
  /** Whether any of them is still good: with expired ones only, nobody is signed in. */
  live: boolean;
}

/** The sid of the event when they end: the current one, or the only one there is. */
const sidOfLogout = ({ currentSid, sids }: BrowserSessions): string | undefined =>
  currentSid ?? (sids.length === 1 ? sids[0] : undefined);

/** The user was disabled, or their password replaced, since the login read them. */
export class SessionRefused extends UnauthorizedException {}

/** The session to keep was ended, changed or restricted by another request, or has expired. */
export class SessionChanged extends ConflictException {}

// Enough to choose a password; a temporary one is known to somebody else.
const RESTRICTED_MS = 15 * 60_000;
// Long enough to ask again when an answer did not arrive.
const REPLACED_COOKIE_MS = 5 * 60_000;
const AMR = ['pwd'];
const COLUMNS = `s.sid, s.user_id AS "userId", s.auth_time_ms AS "authTimeMs", s.amr, s.restricted`;
/** The cookie $1 opens the session at the time $2. */
const OPENS = `(cookie_hash = $1 OR previous_cookie_hash = $1 AND previous_cookie_until > $2)
  AND expires_at > $2`;

/**
 * Ends sessions with what was issued under them, all or nothing, and however many there are: whoever
 * logs in again and again must not become impossible to lock out. Used codes stay: they are how a
 * replay is detected. Always sessions first, then refresh tokens, then codes, so that two requests
 * ending the same session cannot deadlock. An exchange that is storing its refresh token meanwhile
 * looks for the session afterwards (`AuthorizationFlow.stillHolds`).
 */
async function endWhere(
  client: PoolClient,
  column: 'sid' | 'user_id',
  ids: string[],
  revokeRefreshTokens: () => Promise<void>,
  keptSid: string | null = null,
): Promise<void> {
  await changeMany(
    client,
    `DELETE FROM sso_sessions WHERE ${column} = ANY($1) AND sid IS DISTINCT FROM $2`,
    [ids, keptSid],
  );
  await revokeRefreshTokens();
  await changeMany(
    client,
    `DELETE FROM authorization_codes WHERE ${column} = ANY($1) AND used_at IS NULL`,
    [ids],
  );
}

/**
 * The sessions of the browser that sent the cookie, also when a login replaced that cookie in the
 * meantime. As they are once nobody else is changing them, and locked. With them, their user and
 * `userId`.
 *
 * The users first, like everybody, and here both in one order. Whoever adds, renews or ends sessions
 * holds their user like this, so that none can be added to those of a browser while they end.
 *
 * Only the last replaced cookie is remembered: a post that is still under way while the browser logs
 * in once more is not found by its cookie.
 */
async function lockBrowser(
  client: PoolClient,
  cookieValue: string | undefined,
  userId?: string,
): Promise<BrowserSessions | undefined> {
  const cookieHash = cookieValue === undefined ? null : sha256Hex(cookieValue);
  const found = await client.query<Pick<BrowserSessions, 'id' | 'userId'>>(
    `SELECT browser_id AS id, user_id AS "userId" FROM sso_sessions
      WHERE cookie_hash = $1 OR previous_cookie_hash = $1 LIMIT 1`,
    [cookieHash],
  );
  const [browser] = found.rows;
  await client.query('SELECT FROM users WHERE id IN ($1, $2) ORDER BY id FOR NO KEY UPDATE', [
    userId,
    browser?.userId,
  ]);
  if (browser === undefined) return undefined;
  const { rows } = await client.query<{ sid: string; current: boolean; live: boolean }>(
    `SELECT sid, cookie_hash = $2 AS current, expires_at > $3 AS live FROM sso_sessions
      WHERE browser_id = $1 ORDER BY sid FOR UPDATE`,
    [browser.id, cookieHash, Date.now()],
  );
  if (rows.length === 0) return undefined; // ended meanwhile
  const currentSid = rows.find(({ current }) => current)?.sid;
  const live = rows.some(row => row.live);
  return { ...browser, sids: rows.map(({ sid }) => sid), currentSid, live };
}

/**
 * A new sid and a new cookie for a session that goes on. So whatever is being issued under the old
 * sid finds no session and is refused, like after a logout. Not DELETE and INSERT: see `insert`.
 * Throws when there is no such live, full session any more: going on would end every other session of
 * the user and keep nothing.
 *
 * Somebody else may have a copy of the old cookie, and that may be why the password is reset. It
 * still opens the session until the new one is used (`lookUp`) or they sign in again (`start`), and
 * for 5 minutes at most, because it is all that the administrator has when the answer is lost: with
 * it they can reset again, which is what the session is kept for. Until then a copy can do that too,
 * and nothing here tells them apart. Resetting again gives it no more time.
 */
async function renew(
  client: PoolClient,
  userId: string,
  { sid, cookieValue, newCookieValue }: KeptSession,
): Promise<string> {
  const renewed = randomUUID();
  const now = Date.now();
  // Only one that this cookie still opens: it may have expired, a login in the same browser may have
  // restricted it or replaced the cookie, or the cookie that replaced this one may have been used,
  // while the new password was being hashed.
  const { rowCount } = await client.query(
    `UPDATE sso_sessions SET sid = $3, cookie_hash = $4, previous_cookie_hash = $1,
            previous_cookie_until = CASE cookie_hash WHEN $1 THEN $5 ELSE previous_cookie_until END
      WHERE ${OPENS} AND sid = $6 AND user_id = $7 AND NOT restricted`,
    [
      sha256Hex(cookieValue),
      now,
      renewed,
      sha256Hex(newCookieValue),
      now + REPLACED_COOKIE_MS,
      sid,
      userId,
    ],
  );
  if (rowCount !== 1) throw new SessionChanged();
  return renewed;
}

/**
 * The events of a login, last in its transaction, when everything is locked. First the logout of
 * `replaced`, the sessions of somebody else that it ended: with no actor, because their user did not
 * ask for it.
 */
async function recordLogin(
  client: PoolClient,
  { userId, sid, restricted }: SsoSession,
  { afterPasswordChange, replaced }: { afterPasswordChange: boolean; replaced?: BrowserSessions },
): Promise<void> {
  if (replaced !== undefined) {
    await recordEvent(client, {
      action: 'logout',
      userId: replaced.userId,
      sid: sidOfLogout(replaced),
      details: { sids: replaced.sids, replaced: true },
    });
  }
  await recordEvent(client, {
    action: 'login.succeeded',
    actorId: userId,
    userId,
    sid,
    ...(restricted && { details: { temporary: true } }),
    ...(afterPasswordChange && { details: { afterPasswordChange: true } }),
  });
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

  /**
   * Nobody is signed in with it, but it leads to what was issued under a session and may be alive:
   * the session has expired, or a login just gave it another cookie.
   */
  async hasExpired(cookieValue: string | undefined): Promise<boolean> {
    if (cookieValue === undefined) return false;
    const { rowCount } = await this.pool.query(
      `SELECT FROM sso_sessions
        WHERE (cookie_hash = $1 AND expires_at <= $2 OR previous_cookie_hash = $1)
          AND NOT restricted LIMIT 1`,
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
   * Starts a session with a new cookie, in place of the one of the `previous` cookie. When another
   * login of the same user just did that, it starts one more next to it, for the same browser.
   * Throws `SessionRefused` for a disabled user, when `passwordHash` is not the stored one any more,
   * and when `restricted` does not match whether the password is temporary. The last one does not
   * notice a temporary password replaced by another temporary one: `passwordHash` does.
   *
   * With its event, after the one of the sessions of somebody else that it ends, or not at all.
   */
  async start(
    userId: string,
    { passwordHash, previous, restricted = false, afterPasswordChange = false }: StartOptions,
  ): Promise<{ cookieValue: string; session: SsoSession }> {
    const cookieValue = newOpaque();
    const session = await inTransaction(this.pool, async client => {
      // The lock on the user makes a racing "disable" or "reset password" wait for this session, and
      // end it; or makes this wait for them, and then find no row.
      const before = await lockBrowser(client, previous, userId);
      const { rowCount } = await client.query(
        `SELECT FROM users
          WHERE id = $1 AND NOT disabled AND must_change_password = $2 AND password_hash = $3`,
        [userId, restricted, passwordHash],
      );
      if (rowCount === 0) return undefined;
      const same = before?.userId === userId ? before : undefined;
      const replaced = same === undefined ? before : undefined;
      if (replaced !== undefined) await this.endBrowser(client, replaced);
      // Who signs in needs no old cookie to repeat a reset with: none opens anything from now on.
      await client.query(
        'UPDATE sso_sessions SET previous_cookie_until = NULL WHERE browser_id = $1',
        [same?.id],
      );
      const started: SsoSession = {
        // The same user's goes on, also an expired one: so a later logout still reaches what was
        // issued under it.
        sid: same?.currentSid ?? randomUUID(),
        userId,
        authTimeMs: Date.now(),
        amr: AMR,
        restricted,
      };
      await this.insert(client, started, {
        browserId: same?.id ?? randomUUID(),
        cookieHash: sha256Hex(cookieValue),
        previousCookieHash: same && previous !== undefined ? sha256Hex(previous) : null,
        credentialHash: restricted ? sha256Hex(passwordHash) : null,
      });
      await recordLogin(client, started, { afterPasswordChange, replaced });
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
   * Ends the sessions of the browser that has the cookie, or had it until a login replaced it, with
   * every refresh token issued under them, in all apps. Also expired or restricted ones, because
   * those tokens may live longer. With the event of the logout, which names the `app` that asked for
   * it, or not at all. Undefined when there is none.
   */
  end(cookieValue: string | undefined, app?: AskingApp): Promise<EndedSession | undefined> {
    return this.endIf(cookieValue, () => true, app);
  }

  /** The same, for an app that knows a sid: only if it is still that of one of those sessions. */
  endHinted(
    cookieValue: string | undefined,
    sid: string,
    app?: AskingApp,
  ): Promise<EndedSession | undefined> {
    return this.endIf(cookieValue, sids => sids.includes(sid), app);
  }

  /**
   * With every refresh token of the user, also those that outlived their session, and every unused
   * code. Only in the transaction of `client`, which also records why: no event is written here. The
   * session `kept` stays, under a new sid and with its new cookie, and nothing that was issued under
   * it.
   */
  async endAllForUser(userId: string, client: PoolClient, kept?: KeptSession): Promise<void> {
    // The user first, like `start`: a login that is starting commits, and its session ends too.
    await client.query('SELECT FROM users WHERE id = $1 FOR NO KEY UPDATE', [userId]);
    const keptSid = kept === undefined ? null : await renew(client, userId, kept);
    const revoke = () => this.refreshTokens.revokeSubject(userId, client);
    await endWhere(client, 'user_id', [userId], revoke, keptSid);
  }

  /** The same, because an administrator asked for it: with its event, or not at all. */
  endAllBy(userId: string, actor: Actor): Promise<void> {
    return inTransaction(this.pool, async client => {
      await this.endAllForUser(userId, client);
      await recordEvent(client, { ...actor, action: 'user.end-sessions', userId });
    });
  }

  private async endIf(
    cookieValue: string | undefined,
    condition: (sids: string[]) => boolean,
    app: AskingApp | undefined,
  ): Promise<EndedSession | undefined> {
    if (cookieValue === undefined) return undefined;
    return inTransaction(this.pool, async client => {
      const browser = await lockBrowser(client, cookieValue);
      if (browser === undefined || !condition(browser.sids)) return undefined;
      await this.endBrowser(client, browser);
      const { userId, sids, live } = browser;
      await recordEvent(client, {
        action: 'logout',
        actorId: live ? userId : undefined,
        userId,
        clientId: app?.clientId,
        sid: sidOfLogout(browser),
        details: { sids },
      });
      return { userId };
    });
  }

  private endBrowser(client: PoolClient, { sids }: BrowserSessions): Promise<void> {
    return endWhere(client, 'sid', sids, () => this.refreshTokens.revokeBySid(sids, client));
  }

  /**
   * Also writes over the row of a `sid` that goes on. Not DELETE and INSERT: whoever waits for the
   * row, to end or to hold the session, goes on with its new version, and would miss a new row.
   */
  private async insert(
    client: PoolClient,
    { sid, userId, authTimeMs, amr, restricted }: SsoSession,
    { browserId, cookieHash, previousCookieHash, credentialHash }: StoredWith,
  ): Promise<void> {
    const lifetimeMs = restricted ? RESTRICTED_MS : this.config.ttl.ssoSec * 1000;
    await client.query(
      `INSERT INTO sso_sessions
         (sid, browser_id, cookie_hash, previous_cookie_hash, user_id, auth_time_ms, amr,
          restricted, credential_hash, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
       ON CONFLICT (sid) DO UPDATE SET
         cookie_hash = EXCLUDED.cookie_hash,
         previous_cookie_hash = EXCLUDED.previous_cookie_hash,
         auth_time_ms = EXCLUDED.auth_time_ms,
         amr = EXCLUDED.amr,
         restricted = EXCLUDED.restricted,
         credential_hash = EXCLUDED.credential_hash,
         expires_at = EXCLUDED.expires_at`,
      [
        sid,
        browserId,
        cookieHash,
        previousCookieHash,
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
    const cookieHash = sha256Hex(cookieValue);
    const { rows } = await this.pool.query<T & { oldOneOpens?: boolean }>(
      `SELECT ${columns}, cookie_hash = $1 AND previous_cookie_until IS NOT NULL AS "oldOneOpens"
         FROM sso_sessions s JOIN users u ON u.id = s.user_id
        WHERE ${OPENS} AND s.restricted = $3 AND NOT u.disabled`,
      [cookieHash, Date.now(), restricted],
    );
    const [found] = rows;
    if (found === undefined) return undefined;
    const { oldOneOpens, ...session } = found;
    if (oldOneOpens === true && !(await this.closeOldOne(cookieHash))) return undefined;
    return session as unknown as T;
  }

  /**
   * The browser has the new cookie, so the one before it opens nothing from now on. False when this
   * cookie does not open the session any more either: a reset by the old one came first.
   */
  private async closeOldOne(cookieHash: string): Promise<boolean> {
    const { rowCount } = await this.pool.query(
      'UPDATE sso_sessions SET previous_cookie_until = NULL WHERE cookie_hash = $1',
      [cookieHash],
    );
    return rowCount === 1;
  }
}
