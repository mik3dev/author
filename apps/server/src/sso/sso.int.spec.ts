import { randomUUID } from 'node:crypto';
import { Logger } from '@nestjs/common';
import type { Pool } from 'pg';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { loginUntilWaitedFor, untilBlockedBy } from '../../test/locks.js';
import { setPassword } from '../../test/passwords.js';
import { testConfig } from '../../test/test-config.js';
import { usePgTestDb } from '../../test/test-db.js';
import { AuditLog } from '../audit/audit-log.js';
import { inTransaction } from '../db/pool.js';
import { newOpaque, sha256Hex } from '../opaque.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import { UsersRepository } from '../users/users.repository.js';
import { type KeptSession, SessionChanged, SessionRefused, SsoService } from './sso.service.js';

const HOUR = 3_600_000;
const db = usePgTestDb();
Logger.overrideLogger(false); // each login and logout logs a line

let pool: Pool;
let users: UsersRepository;
let sso: SsoService;
let refreshTokens: PgRefreshTokenStore;
beforeAll(async () => {
  pool = await db.freshPool();
  users = new UsersRepository(pool);
  refreshTokens = new PgRefreshTokenStore(pool, new AuditLog(pool));
  sso = new SsoService(pool, testConfig('postgres://unused'), refreshTokens);
  await pool.query(`INSERT INTO apps (client_id, name, type) VALUES ('app', 'App', 'public')`);
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

async function addUser(mustChangePassword = false): Promise<string> {
  const user = await users.create({
    email: `${randomUUID()}@example.com`,
    name: 'Ada',
    passwordHash: 'hash',
    isAdmin: false,
    mustChangePassword,
  });
  return user === 'duplicate' ? expect.unreachable() : user.id;
}

/** `start` after a login that verified the hash of `addUser`. */
const start = (userId: string, options: Partial<Parameters<SsoService['start']>[1]> = {}) =>
  sso.start(userId, { passwordHash: 'hash', ...options });

const endAll = (userId: string, kept?: KeptSession): Promise<void> =>
  inTransaction(pool, client => sso.endAllForUser(userId, client, kept));

async function addCode(userId: string, sid: string, usedAt: number | null = null) {
  const hash = randomUUID();
  await pool.query(
    `INSERT INTO authorization_codes (code_hash, client_id, redirect_uri, code_challenge, scope,
       user_id, sid, auth_time_ms, amr, expires_at, used_at)
     VALUES ($1, 'app', 'https://app.example/cb', 'x', '{openid}', $2, $3, 1, '{pwd}', 2, $4)`,
    [hash, userId, sid, usedAt],
  );
  return hash;
}

const codesOf = async (userId: string): Promise<string[]> => {
  const sql = 'SELECT code_hash FROM authorization_codes WHERE user_id = $1';
  return (await pool.query(sql, [userId])).rows.map(row => row.code_hash);
};
/** A refresh token issued under the session, as its hash. */
async function addRefreshToken(userId: string, sid: string): Promise<string> {
  const tokenHash = randomUUID();
  await refreshTokens.save({
    tokenHash,
    familyId: randomUUID(),
    expiresAt: Date.now() + 720 * HOUR,
    session: {
      subject: userId,
      amr: ['pwd'],
      authTimeSec: 1,
      clientId: 'app',
      audience: undefined,
      loginId: sid,
      claims: {},
    },
  });
  return tokenHash;
}
/** Uses it up. */
const isAlive = async (tokenHash: string) =>
  (await refreshTokens.consume(tokenHash, Date.now())).status === 'ok';
const sessionsOf = async (userId: string) =>
  (await pool.query('SELECT * FROM sso_sessions WHERE user_id = $1', [userId])).rows;

/** Moves the clock; Postgres and its driver keep the real timers. */
const later = (ms: number) => vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + ms });

describe('SsoService.start', () => {
  it('stores only the hash of the cookie', async () => {
    const userId = await addUser();
    const { cookieValue, session } = await start(userId);
    expect(cookieValue).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const rows = await sessionsOf(userId);
    expect(rows).toMatchObject([{ sid: session.sid, cookie_hash: sha256Hex(cookieValue) }]);
    expect(JSON.stringify(rows)).not.toContain(cookieValue);
  });

  it('keeps the sid and changes the cookie when the same user logs in again', async () => {
    const userId = await addUser();
    const first = await start(userId);
    const code = await addCode(userId, first.session.sid);
    const token = await addRefreshToken(userId, first.session.sid);
    later(11 * HOUR);
    const second = await start(userId, { previous: first.cookieValue });
    expect(second.session.sid).toBe(first.session.sid);
    expect(second.session.authTimeMs).toBeGreaterThanOrEqual(first.session.authTimeMs + 11 * HOUR);
    expect(await sso.find(first.cookieValue)).toBeUndefined();
    expect(await codesOf(userId)).toEqual([code]);
    expect(await isAlive(token)).toBe(true);
    later(11 * HOUR); // 22 hours after the first login: the 12 hours started again
    expect(await sso.find(second.cookieValue)).toEqual(second.session);
  });

  it('ends the previous session when a different user logs in', async () => {
    const [ada, eve] = [await addUser(), await addUser()];
    const [first, elsewhere] = [await start(ada), await start(ada)];
    await addCode(ada, first.session.sid);
    const token = await addRefreshToken(ada, first.session.sid);
    const kept = await addRefreshToken(ada, elsewhere.session.sid);
    const second = await start(eve, { previous: first.cookieValue });
    expect(second.session.sid).not.toBe(first.session.sid);
    expect(await sso.find(first.cookieValue)).toBeUndefined();
    expect(await sessionsOf(ada)).toMatchObject([{ sid: elsewhere.session.sid }]);
    expect(await codesOf(ada)).toEqual([]);
    expect(await isAlive(token)).toBe(false);
    expect(await isAlive(kept)).toBe(true);
    expect(await sso.find(second.cookieValue)).toMatchObject({ userId: eve });
  });

  it('starts a new session when the previous cookie is unknown', async () => {
    const userId = await addUser();
    const { cookieValue } = await start(userId, { previous: 'made up' });
    expect(await sso.find(cookieValue)).toMatchObject({ userId, amr: ['pwd'], restricted: false });
  });

  it('gives each of two simultaneous logins with one previous cookie a session', async () => {
    const userId = await addUser();
    const { cookieValue: previous } = await start(userId);
    const both = await Promise.all([1, 2].map(() => start(userId, { previous })));
    for (const { cookieValue, session } of both) {
      expect(await sso.find(cookieValue)).toEqual(session);
    }
  });

  it('gives the sid to the first of two logins with one previous cookie', async () => {
    const userId = await addUser();
    const first = await start(userId);
    const previous = first.cookieValue;
    const login = await loginUntilWaitedFor(sso, pool, { userId, previous });
    const [one, two] = await Promise.all([login.done, start(userId, { previous })]);
    expect(one.session.sid).toBe(first.session.sid);
    expect(two.session.sid).not.toBe(first.session.sid);
    expect(await sso.find(one.cookieValue)).toEqual(one.session);
    expect(await sso.find(two.cookieValue)).toEqual(two.session);
    expect(await sso.find(previous)).toBeUndefined();
  });

  it('keeps the sid of an expired previous session', async () => {
    const userId = await addUser();
    const first = await start(userId);
    later(13 * HOUR);
    expect(await sso.find(first.cookieValue)).toBeUndefined();
    const second = await start(userId, { previous: first.cookieValue });
    expect(second.session.sid).toBe(first.session.sid);
    expect(await sso.find(second.cookieValue)).toEqual(second.session);
  });

  it('puts a restricted session in place of a full one, and the reverse', async () => {
    const userId = await addUser();
    const full = await start(userId);
    await setPassword(pool, userId, 'temporary', true);
    const restricted = await start(userId, {
      passwordHash: 'temporary',
      restricted: true,
      previous: full.cookieValue,
    });
    expect(await sso.find(full.cookieValue)).toBeUndefined();
    expect(await sso.find(restricted.cookieValue)).toBeUndefined();
    expect(await sso.findRestricted(restricted.cookieValue)).toEqual({
      ...restricted.session,
      credentialHash: sha256Hex('temporary'),
    });
    await setPassword(pool, userId, 'chosen', false);
    const again = await start(userId, {
      passwordHash: 'chosen',
      previous: restricted.cookieValue,
    });
    expect(await sso.findRestricted(restricted.cookieValue)).toBeUndefined();
    expect(await sso.find(again.cookieValue)).toEqual(again.session);
    expect(await sessionsOf(userId)).toMatchObject([
      { sid: full.session.sid, restricted: false, credential_hash: null },
    ]);
  });

  it('waits for a logout in progress, and does not bring its sid back', async () => {
    const userId = await addUser();
    const first = await start(userId);
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('DELETE FROM sso_sessions WHERE sid = $1', [first.session.sid]);
      const login = start(userId, { previous: first.cookieValue });
      await untilBlockedBy(pool, client);
      await client.query('COMMIT');
      const { session } = await login;
      expect(session.sid).not.toBe(first.session.sid);
      expect(await sessionsOf(userId)).toMatchObject([{ sid: session.sid }]);
    } finally {
      client.release(true);
    }
  });

  it('refuses a disabled or unknown user, and leaves the previous session alone', async () => {
    const [ada, eve] = [await addUser(), await addUser()];
    const { cookieValue: previous } = await start(ada);
    await users.setDisabled(eve, true);
    await expect(start(eve, { previous })).rejects.toThrow(SessionRefused);
    await expect(start(randomUUID(), { previous })).rejects.toThrow(SessionRefused);
    expect(await sso.find(previous)).toMatchObject({ userId: ada });
    expect(await sessionsOf(eve)).toEqual([]);
  });

  it('refuses when the verified password is not the current one', async () => {
    // Also from one temporary password to another: only the hash tells them apart.
    for (const restricted of [false, true]) {
      const userId = await addUser(restricted);
      await setPassword(pool, userId, 'other', restricted);
      await expect(start(userId, { restricted })).rejects.toThrow(SessionRefused);
      expect(await sessionsOf(userId)).toEqual([]);
      await start(userId, { restricted, passwordHash: 'other' });
    }
  });

  it('binds a session that goes on to the new temporary password', async () => {
    const userId = await addUser(true);
    const first = await start(userId, { restricted: true });
    await setPassword(pool, userId, 'second temporary', true);
    const second = await start(userId, {
      restricted: true,
      passwordHash: 'second temporary',
      previous: first.cookieValue,
    });
    expect(second.session.sid).toBe(first.session.sid);
    expect(await sso.findRestricted(second.cookieValue)).toMatchObject({
      credentialHash: sha256Hex('second temporary'),
    });
  });

  it('refuses a session that does not match whether the password must change', async () => {
    await expect(start(await addUser(true))).rejects.toThrow(SessionRefused);
    await expect(start(await addUser(false), { restricted: true })).rejects.toThrow(SessionRefused);
  });

  it('waits for a "disable user" in progress, and then refuses', async () => {
    const userId = await addUser();
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('UPDATE users SET disabled = true WHERE id = $1', [userId]);
      const outcome = start(userId).then(
        () => 'started',
        (error: unknown) => error,
      );
      await untilBlockedBy(pool, client);
      await client.query('COMMIT');
      expect(await outcome).toBeInstanceOf(SessionRefused);
    } finally {
      client.release(true);
    }
  });

  it('leaves no session when it races "disable user"', async () => {
    for (let round = 0; round < 10; round++) {
      const userId = await addUser();
      const disable = () =>
        users.setDisabled(userId, true, client => sso.endAllForUser(userId, client));
      await Promise.allSettled([start(userId), disable(), start(userId)]);
      expect(await sessionsOf(userId)).toEqual([]);
    }
  });
});

describe('a login form sent more than once', () => {
  /** A session with something issued under it, and the cookie that all the posts send. */
  async function signedIn() {
    const userId = await addUser();
    const { cookieValue: previous, session } = await start(userId);
    await addCode(userId, session.sid);
    const token = await addRefreshToken(userId, session.sid);
    return { userId, previous, sid: session.sid, token };
  }
  type SignedIn = Awaited<ReturnType<typeof signedIn>>;

  /** The first login goes on with the session. The second one waits for it, or comes after it. */
  async function twice({ userId, previous }: SignedIn, overlap = true) {
    if (!overlap) {
      const first = await start(userId, { previous });
      return { first, second: await start(userId, { previous }) };
    }
    const login = await loginUntilWaitedFor(sso, pool, { userId, previous });
    const [first, second] = await Promise.all([login.done, start(userId, { previous })]);
    return { first, second };
  }

  async function expectAllEnded({ userId, token }: SignedIn): Promise<void> {
    expect(await sessionsOf(userId)).toEqual([]);
    expect(await codesOf(userId)).toEqual([]);
    expect(await isAlive(token)).toBe(false);
  }

  // The browser keeps the cookie of one of the answers, and nobody knows of which.
  it.each(['first', 'second'] as const)('ends all of it with the %s cookie', async kept => {
    for (const [expired, overlap] of [
      [false, false],
      [false, true],
      [true, false],
      [true, true],
    ]) {
      const scene = await signedIn();
      if (expired) later(13 * HOUR);
      const logins = await twice(scene, overlap);
      await addCode(scene.userId, logins.second.session.sid);
      const another = await addRefreshToken(scene.userId, logins.second.session.sid);
      expect(await sso.end(logins[kept].cookieValue)).toEqual({ userId: scene.userId });
      await expectAllEnded(scene);
      expect(await isAlive(another)).toBe(false);
      vi.useRealTimers();
    }
  });

  it.each(['first', 'second'] as const)(
    'ends all of it after one more login with the %s cookie',
    async kept => {
      const scene = await signedIn();
      const logins = await twice(scene);
      const last = await start(scene.userId, { previous: logins[kept].cookieValue });
      expect(last.session.sid).toBe(logins[kept].session.sid);
      expect(await sessionsOf(scene.userId)).toHaveLength(2);
      expect(await sso.end(last.cookieValue)).toEqual({ userId: scene.userId });
      await expectAllEnded(scene);
    },
  );

  it('gives each of three a session, and ends the three with any of them', async () => {
    for (const kept of [0, 1, 2]) {
      const scene = await signedIn();
      const { userId, previous } = scene;
      const logins = await Promise.all([1, 2, 3].map(() => start(userId, { previous })));
      const sids = logins.map(({ session }) => session.sid);
      expect(new Set(sids).size).toBe(3);
      expect(sids).toContain(scene.sid);
      for (const { cookieValue, session } of logins) {
        expect(await sso.find(cookieValue)).toEqual(session);
      }
      await sso.end(logins[kept]!.cookieValue);
      await expectAllEnded(scene);
    }
  });

  it('ends all of it with the replaced cookie, which signs nobody in', async () => {
    const scene = await signedIn();
    await twice(scene);
    expect(await sso.find(scene.previous)).toBeUndefined();
    expect(await sso.end(scene.previous)).toEqual({ userId: scene.userId });
    await expectAllEnded(scene);
  });

  it('endHinted takes the sid of any of them, and of no other browser', async () => {
    for (const hinted of ['first', 'second'] as const) {
      const scene = await signedIn();
      const elsewhere = await start(scene.userId);
      const logins = await twice(scene);
      const { cookieValue } = logins[hinted === 'first' ? 'second' : 'first'];
      expect(await sso.endHinted(cookieValue, elsewhere.session.sid)).toBeUndefined();
      expect(await sso.endHinted(cookieValue, logins[hinted].session.sid)).toEqual({
        userId: scene.userId,
      });
      expect(await sessionsOf(scene.userId)).toMatchObject([{ sid: elsewhere.session.sid }]);
      expect(await isAlive(scene.token)).toBe(false);
    }
  });

  it.each(['first', 'second', 'replaced'] as const)(
    'ends all of it when another user logs in with the %s cookie',
    async kept => {
      const scene = await signedIn();
      const logins = await twice(scene);
      const previous = kept === 'replaced' ? scene.previous : logins[kept].cookieValue;
      const eve = await start(await addUser(), { previous });
      await expectAllEnded(scene);
      // The cookie of one user never leads to what another one has.
      expect(await sso.end(previous)).toBeUndefined();
      expect(await sso.find(eve.cookieValue)).toEqual(eve.session);
    },
  );

  it('ends one that is just being added', async () => {
    const scene = await signedIn();
    const { userId, previous } = scene;
    const { cookieValue } = await start(userId, { previous });
    const login = await loginUntilWaitedFor(sso, pool, { userId, previous });
    const [added] = await Promise.all([login.done, sso.end(cookieValue)]);
    expect(await sso.find(added.cookieValue)).toBeUndefined();
    await expectAllEnded(scene);
  });

  it('locks its user and that of the browser by id, not as they are in the table', async () => {
    let [first, second] = [await addUser(), await addUser()];
    while (first < second) [first, second] = [second, await addUser()];
    for (const [userId, before] of [
      [first, second],
      [second, first],
    ] as const) {
      const { cookieValue: previous } = await start(before);
      const holder = await pool.connect();
      try {
        await holder.query('BEGIN');
        await holder.query('SELECT FROM users WHERE id = $1 FOR UPDATE', [second]);
        const login = start(userId, { previous });
        await untilBlockedBy(pool, holder);
        const free = 'SELECT FROM users WHERE id = $1 FOR UPDATE SKIP LOCKED';
        expect((await pool.query(free, [first])).rowCount).toBe(1); // its turn comes after
        await holder.query('COMMIT');
        await login;
      } finally {
        holder.release(true);
      }
    }
  });

  it('does not deadlock when everything comes at once', async () => {
    for (let round = 0; round < 5; round++) {
      const [ada, eve] = [await signedIn(), await signedIn()];
      const logins = await Promise.all([
        start(ada.userId, { previous: ada.previous }),
        start(eve.userId, { previous: ada.previous }),
        start(ada.userId, { previous: eve.previous }),
        start(ada.userId, { previous: ada.previous }),
        start(eve.userId, { previous: eve.previous }),
      ]);
      const cookies = [ada.previous, eve.previous, ...logins.map(login => login.cookieValue)];
      await Promise.all([
        ...cookies.map(cookie => sso.end(cookie)),
        ...cookies.map(previous => start(ada.userId, { previous })),
        endAll(ada.userId),
      ]);
      await Promise.all([ada, eve].map(({ userId }) => endAll(userId)));
      await expectAllEnded(ada);
      await expectAllEnded(eve);
    }
  });
});

describe('SsoService.find', () => {
  it('returns the session, and nothing for a missing or unknown cookie', async () => {
    const userId = await addUser();
    const { cookieValue, session } = await start(userId);
    expect(session).toEqual({
      sid: expect.stringMatching(/^[0-9a-f-]{36}$/),
      userId,
      authTimeMs: expect.any(Number),
      amr: ['pwd'],
      restricted: false,
    });
    expect(await sso.find(cookieValue)).toEqual(session);
    expect(await sso.find(undefined)).toBeUndefined();
    expect(await sso.find('')).toBeUndefined();
    expect(await sso.find(sha256Hex(cookieValue))).toBeUndefined();
  });

  it('returns nothing after 12 hours', async () => {
    const { cookieValue } = await start(await addUser());
    later(12 * HOUR - 1000);
    expect(await sso.find(cookieValue)).toBeDefined();
    later(1000);
    expect(await sso.find(cookieValue)).toBeUndefined();
  });

  it('returns nothing for a disabled user', async () => {
    const userId = await addUser();
    const { cookieValue } = await start(userId);
    await users.setDisabled(userId, true);
    expect(await sso.find(cookieValue)).toBeUndefined();
  });

  it('never returns a restricted session; findRestricted returns nothing else', async () => {
    const restricted = await start(await addUser(true), { restricted: true });
    const full = await start(await addUser());
    expect(await sso.find(restricted.cookieValue)).toBeUndefined();
    expect(await sso.findRestricted(restricted.cookieValue)).toEqual({
      ...restricted.session,
      credentialHash: sha256Hex('hash'),
    });
    expect(restricted.session.restricted).toBe(true);
    expect(await sso.findRestricted(full.cookieValue)).toBeUndefined();
  });

  it('keeps a restricted session for 15 minutes, of an enabled user', async () => {
    const userId = await addUser(true);
    const { cookieValue } = await start(userId, { restricted: true });
    later(HOUR / 4 - 1000);
    expect(await sso.findRestricted(cookieValue)).toBeDefined();
    later(1000);
    expect(await sso.findRestricted(cookieValue)).toBeUndefined();
    vi.useRealTimers();
    await users.setDisabled(userId, true);
    expect(await sso.findRestricted(cookieValue)).toBeUndefined();
  });
});

describe('SsoService.end and endHinted', () => {
  it('end nothing without a cookie of ours', async () => {
    const { cookieValue, session } = await start(await addUser());
    for (const cookie of [undefined, '', 'made up', sha256Hex(cookieValue), session.sid]) {
      expect(await sso.end(cookie)).toBeUndefined();
      expect(await sso.endHinted(cookie, session.sid)).toBeUndefined();
    }
    expect(await sso.find(cookieValue)).toEqual(session);
  });

  it('endHinted ends the session of the cookie only when it has that sid', async () => {
    const userId = await addUser();
    const [here, elsewhere] = [await start(userId), await start(userId)];
    expect(await sso.endHinted(here.cookieValue, elsewhere.session.sid)).toBeUndefined();
    expect(await sso.find(here.cookieValue)).toEqual(here.session);
    expect(await sso.endHinted(here.cookieValue, here.session.sid)).toEqual({ userId });
    expect(await sessionsOf(userId)).toMatchObject([{ sid: elsewhere.session.sid }]);
  });

  // Nobody is signed in with these, but what was issued under the sid may be alive.
  it.each<[string, (userId: string, previous: string) => Promise<string>]>([
    [
      'expired',
      async (_, previous) => {
        later(13 * HOUR);
        return previous;
      },
    ],
    [
      'restricted',
      async (userId, previous) => {
        await setPassword(pool, userId, 'temporary', true);
        const options = { passwordHash: 'temporary', restricted: true, previous };
        return (await start(userId, options)).cookieValue;
      },
    ],
  ])('end one that is %s, too', async (_, change) => {
    for (const end of [
      (cookie: string) => sso.end(cookie),
      (cookie: string, sid: string) => sso.endHinted(cookie, sid),
    ]) {
      const userId = await addUser();
      const { cookieValue, session } = await start(userId);
      const token = await addRefreshToken(userId, session.sid);
      const cookie = await change(userId, cookieValue);
      expect(await end(cookie, session.sid)).toEqual({ userId });
      expect(await sessionsOf(userId)).toEqual([]);
      expect(await isAlive(token)).toBe(false);
      vi.useRealTimers();
    }
  });

  it('hasExpired tells an expired session from none, a live and a restricted one', async () => {
    const userId = await addUser();
    const { cookieValue } = await start(userId);
    expect(await sso.hasExpired(cookieValue)).toBe(false);
    later(13 * HOUR);
    expect(await sso.hasExpired(cookieValue)).toBe(true);
    for (const cookie of [undefined, 'made up']) expect(await sso.hasExpired(cookie)).toBe(false);
    vi.useRealTimers();
    await setPassword(pool, userId, 'temporary', true);
    const restricted = await start(userId, { passwordHash: 'temporary', restricted: true });
    later(13 * HOUR);
    expect(await sso.hasExpired(restricted.cookieValue)).toBe(false);
  });

  it('end it once when two ask at the same time', async () => {
    const userId = await addUser();
    const { cookieValue, session } = await start(userId);
    const both = [sso.end(cookieValue), sso.endHinted(cookieValue, session.sid)];
    const ended = (await Promise.all(both)).filter(Boolean);
    expect(ended).toEqual([{ userId }]);
  });

  // The session goes on under a new sid, and `end(sid)` would find nothing.
  it("wait for a reset of the user's own password: only end still ends the session", async () => {
    const userId = await addUser();
    const { cookieValue, session } = await start(userId);
    for (const [end, result] of [
      [() => sso.endHinted(cookieValue, session.sid), undefined],
      [() => sso.end(cookieValue), { userId }],
    ] as const) {
      const { sid } = (await sso.find(cookieValue))!;
      const reset = await pool.connect();
      try {
        await reset.query('BEGIN');
        await sso.endAllForUser(userId, reset, { sid, cookieValue, newCookieValue: newOpaque() });
        const ended = end();
        await untilBlockedBy(pool, reset);
        await reset.query('COMMIT');
        expect(await ended).toEqual(result);
      } finally {
        reset.release(true);
      }
      expect(await sessionsOf(userId)).toHaveLength(result === undefined ? 1 : 0);
    }
  });
});

describe('the cookie that a reset of the own password replaced', () => {
  /** A session, and the reset that a request with its cookie asks for. */
  async function resetOnce() {
    const userId = await addUser();
    const { cookieValue: old, session } = await start(userId);
    const next = newOpaque();
    await endAll(userId, {
      sid: session.sid,
      cookieValue: old,
      newCookieValue: next,
    });
    const { sid } = (await sso.find(old))!;
    const last = newOpaque();
    const resetAgain = () => endAll(userId, { sid, cookieValue: old, newCookieValue: last });
    return { userId, old, next, last, sid, resetAgain };
  }

  /** Holds the row until `first` waits for it, and then `second` too. */
  async function inOrder<A, B>(sid: string, first: () => Promise<A>, second: () => Promise<B>) {
    const holder = await pool.connect();
    try {
      await holder.query('BEGIN');
      await holder.query('SELECT FROM sso_sessions WHERE sid = $1 FOR UPDATE', [sid]);
      const one = first();
      const [waiting] = await untilBlockedBy(pool, holder);
      const two = second();
      // Before the commit: `two` may fail before its answer comes, and nobody would handle that.
      const both = Promise.allSettled([one, two]);
      await vi.waitFor(async () => {
        const { rowCount } = await pool.query(
          'SELECT FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))',
          [waiting],
        );
        expect(rowCount).toBe(1);
      }, 3000);
      await holder.query('COMMIT');
      return await both;
    } finally {
      holder.release(true);
    }
  }

  it('cannot reset once the new one was used, also when that reset had already begun', async () => {
    const { old, next, last, resetAgain } = await resetOnce();
    expect(await sso.find(next)).toBeDefined();
    await expect(resetAgain()).rejects.toThrow(SessionChanged);
    expect(await sso.find(old)).toBeUndefined();
    expect(await sso.find(last)).toBeUndefined();
    expect(await sso.find(next)).toBeDefined();
  });

  it('loses against the new one when both come at once, or wins and ends it', async () => {
    const lost = await resetOnce();
    const [used, refused] = await inOrder(lost.sid, () => sso.find(lost.next), lost.resetAgain);
    expect(used).toMatchObject({ value: { sid: lost.sid } });
    expect(refused).toMatchObject({ reason: expect.any(SessionChanged) });

    const won = await resetOnce();
    const [done, unused] = await inOrder(won.sid, won.resetAgain, () => sso.find(won.next));
    expect(done).toMatchObject({ status: 'fulfilled' });
    expect(unused).toEqual({ status: 'fulfilled', value: undefined });
    expect(await sso.find(won.last)).toBeDefined();
  });

  // Before any use of the new one, which would close the old one by itself.
  it.each(['old', 'next'] as const)(
    'opens nothing after a login with the %s one, and neither does that one',
    async sent => {
      const scene = await resetOnce();
      const { cookieValue, session } = await start(scene.userId, { previous: scene[sent] });
      expect(await sso.find(scene.old)).toBeUndefined();
      expect(await sso.find(scene[sent])).toBeUndefined();
      expect(await sso.find(cookieValue)).toEqual(session);
    },
  );

  it('lets several requests bring the new one at once', async () => {
    const { next, sid } = await resetOnce();
    const found = await Promise.all(Array.from({ length: 5 }, () => sso.find(next)));
    expect(found.map(session => session?.sid)).toEqual(Array(5).fill(sid));
  });

  it('is written once: an ordinary request only reads', async () => {
    const version = async (sid: string) =>
      (await pool.query('SELECT xmin, ctid FROM sso_sessions WHERE sid = $1', [sid])).rows;
    const { next, sid } = await resetOnce();
    const reset = await version(sid);
    expect(await sso.find(next)).toEqual(expect.objectContaining({ sid }));
    const used = await version(sid);
    expect(used).not.toEqual(reset);
    await sso.find(next);
    expect(await version(sid)).toEqual(used);
  });
});

describe('SsoService.end and endAllForUser', () => {
  it('end revokes the refresh tokens of that session only, in every app', async () => {
    const userId = await addUser();
    const [one, two] = [await start(userId), await start(userId)];
    const revoked = [
      await addRefreshToken(userId, one.session.sid),
      await addRefreshToken(userId, one.session.sid),
    ];
    const kept = await addRefreshToken(userId, two.session.sid);
    expect(await sso.end(one.cookieValue)).toEqual({ userId });
    for (const token of revoked) expect(await isAlive(token)).toBe(false);
    expect(await isAlive(kept)).toBe(true);
  });

  it('endAllForUser revokes every refresh token of the user, also of sessions long gone', async () => {
    const [ada, eve] = [await addUser(), await addUser()];
    const tokens = [
      await addRefreshToken(ada, (await start(ada)).session.sid),
      await addRefreshToken(ada, randomUUID()),
    ];
    const kept = await addRefreshToken(eve, (await start(eve)).session.sid);
    await endAll(ada);
    for (const token of tokens) expect(await isAlive(token)).toBe(false);
    expect(await isAlive(kept)).toBe(true);
  });

  it.each([
    ['end', 'revokeBySid', ({ cookieValue }: { cookieValue: string }) => sso.end(cookieValue)],
    ['endAllForUser', 'revokeSubject', ({ userId }: { userId: string }) => endAll(userId)],
    [
      'the login of another user',
      'revokeBySid',
      async ({ cookieValue }: { cookieValue: string }) =>
        start(await addUser(), { previous: cookieValue }),
    ],
  ] as const)('%s ends the session and its tokens together, or neither', async (_, name, end) => {
    const method = name as 'revokeBySid'; // the one that takes more
    const userId = await addUser();
    const { cookieValue, session } = await start(userId);
    const code = await addCode(userId, session.sid);
    const token = await addRefreshToken(userId, session.sid);
    const revoke = refreshTokens[method].bind(refreshTokens);
    vi.spyOn(refreshTokens, method).mockImplementationOnce(async (id, client) => {
      await revoke(id, client);
      throw new Error('connection lost');
    });
    await expect(end({ userId, cookieValue })).rejects.toThrow('connection lost');
    expect(await sso.find(cookieValue)).toEqual(session);
    expect(await codesOf(userId)).toEqual([code]);
    expect(await isAlive(token)).toBe(true);
  });

  it.each<[string, (login: Awaited<ReturnType<typeof start>>) => Promise<unknown>]>([
    ['end', ({ cookieValue }) => sso.end(cookieValue)],
    ['endHinted', ({ cookieValue, session }) => sso.endHinted(cookieValue, session.sid)],
    ['endAllForUser', ({ session }) => endAll(session.userId)],
  ])('%s waits for a login of the same user in progress, and ends it too', async (_, end) => {
    const userId = await addUser();
    const first = await start(userId);
    await addCode(userId, first.session.sid);
    const token = await addRefreshToken(userId, first.session.sid);
    const login = await loginUntilWaitedFor(sso, pool, { userId, previous: first.cookieValue });
    const [second] = await Promise.all([login.done, end(first)]);
    expect(second.session.sid).toBe(first.session.sid);
    expect(await sso.find(first.cookieValue)).toBeUndefined();
    expect(await sso.find(second.cookieValue)).toBeUndefined();
    expect(await sessionsOf(userId)).toEqual([]);
    expect(await codesOf(userId)).toEqual([]);
    expect(await isAlive(token)).toBe(false);
  });

  it('ends one session with its unused codes; used ones stay to detect a replay', async () => {
    const userId = await addUser();
    const [one, two] = [await start(userId), await start(userId)];
    await addCode(userId, one.session.sid);
    const used = await addCode(userId, one.session.sid, 1);
    const other = await addCode(userId, two.session.sid);
    await sso.end(one.cookieValue);
    expect(await sso.find(one.cookieValue)).toBeUndefined();
    expect(await sso.find(two.cookieValue)).toBeDefined();
    expect((await codesOf(userId)).sort()).toEqual([used, other].sort());
  });

  it('ends every session of one user only', async () => {
    const [ada, eve] = [await addUser(), await addUser()];
    const sessions = [await start(ada), await start(ada)];
    const kept = await start(eve);
    await addCode(ada, sessions[0]!.session.sid);
    const keptCode = await addCode(eve, kept.session.sid);
    await endAll(ada);
    expect(await sessionsOf(ada)).toEqual([]);
    expect(await codesOf(ada)).toEqual([]);
    expect(await sso.find(kept.cookieValue)).toEqual(kept.session);
    expect(await codesOf(eve)).toEqual([keptCode]);
  });
});
