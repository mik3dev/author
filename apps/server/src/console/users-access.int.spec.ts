import { randomUUID } from 'node:crypto';
import { Logger } from '@nestjs/common';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { addApp } from '../../test/apps.js';
import { eventsIn } from '../../test/audit.js';
import {
  type Account,
  addAccount,
  type Browser,
  changePassword,
  login,
  openBrowser,
} from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureLogs } from '../../test/logs.js';
import { untilBlockedBy } from '../../test/locks.js';
import { setPassword } from '../../test/passwords.js';
import { sha256Hex } from '../opaque.js';
import { CodeStore } from '../tokens/code-store.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import { UsersRepository } from '../users/users.repository.js';

const TEMPORARY = /id="temporary-password">([a-z-]+)</;

let server: TestServer;
let users: UsersRepository;
let clientId: string;
let ada: Account;
let admin: Browser;
beforeAll(async () => {
  server = await startServer();
  users = server.app.get(UsersRepository);
  clientId = (await addApp(server)).clientId;
  // The only administrator: every test leaves it that way.
  ada = await addAccount(server, { isAdmin: true });
  admin = openBrowser(server);
  await login(admin, ada).expect(303);
});
afterAll(() => server.close());
afterEach(() => {
  vi.restoreAllMocks();
});

const post = (path: string, form: object = {}, browser: Browser = admin) =>
  browser.post(path).type('form').send(form);
const act = (user: { id: string }, action: string, form: object = {}, browser?: Browser) =>
  post(`/console/users/${user.id}/${action}`, form, browser);
const pathOf = (user: { id: string }) => `/console/users/${user.id}`;
const event = (action: string, user: { id: string }, by: { id: string } = ada) => ({
  event: 'admin.action',
  action: `user.${action}`,
  userId: user.id,
  adminId: by.id,
});

async function signedIn(options: Parameters<typeof addAccount>[1] = {}) {
  const account = await addAccount(server, options);
  const browser = openBrowser(server);
  await login(browser, account).expect(303);
  return { account, browser };
}

/** Everything that a user has open: a session, a refresh token and an unused code. */
async function withEverything() {
  const { account, browser } = await signedIn();
  const { rows } = await server.pool.query<{ sid: string }>(
    'SELECT sid FROM sso_sessions WHERE user_id = $1',
    [account.id],
  );
  const sid = rows[0]!.sid;
  const familyId = randomUUID();
  await server.app.get(PgRefreshTokenStore).save({
    tokenHash: sha256Hex(familyId),
    familyId,
    expiresAt: Date.now() + 3_600_000,
    session: {
      subject: account.id,
      amr: ['pwd'],
      authTimeSec: 1,
      clientId,
      audience: undefined,
      loginId: sid,
      claims: {},
    },
  });
  await server.app.get(CodeStore).create({
    clientId,
    redirectUri: 'https://app.example/cb',
    codeChallenge: 'x',
    scope: ['openid'],
    audience: null,
    userId: account.id,
    sid,
    authTimeMs: Date.now(),
    amr: ['pwd'],
  });
  const count = async (sql: string, value: string): Promise<number> =>
    (await server.pool.query(sql, [value])).rowCount ?? 0;
  const open = async () => ({
    sessions: await count('SELECT FROM sso_sessions WHERE user_id = $1', account.id),
    codes: await count('SELECT FROM authorization_codes WHERE user_id = $1', account.id),
    revoked: await count('SELECT FROM revoked_families WHERE family_id = $1', familyId),
  });
  const ALL_OPEN = { sessions: 1, codes: 1, revoked: 0 };
  const ALL_CLOSED = { sessions: 0, codes: 0, revoked: 1 };
  expect(await open()).toEqual(ALL_OPEN);
  return { account, browser, open, ALL_OPEN, ALL_CLOSED };
}

const CLOSING = [
  ['disable', {}],
  ['reset-password', { confirm: 'yes' }],
  ['end-sessions', {}],
] as const;

describe('closing what a user has open', () => {
  it.each(CLOSING)("%s closes the user's sessions and refresh tokens", async (action, form) => {
    const { account, browser, open, ALL_CLOSED } = await withEverything();
    const other = await withEverything();
    await act(account, action, form).expect(action === 'reset-password' ? 200 : 303);
    expect(await open()).toEqual(ALL_CLOSED);
    expect(await other.open()).toEqual(other.ALL_OPEN);
    await browser.get('/login').expect(200, /<form method="post" action="\/login">/);
    await browser.get('/console').expect(303).expect('location', '/login');
  });

  it.each(CLOSING)('%s does all of it or nothing', async (action, form) => {
    const { account, open, ALL_OPEN } = await withEverything();
    const before = await users.findById(account.id);
    const tokens = server.app.get(PgRefreshTokenStore);
    const revoke = tokens.revokeSubject.bind(tokens);
    vi.spyOn(tokens, 'revokeSubject').mockImplementationOnce(async (subject, db) => {
      await revoke(subject, db);
      throw new Error('connection lost');
    });
    vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const log = captureLogs();
    await act(account, action, form).expect(500);
    expect(await users.findById(account.id)).toEqual(before);
    expect(await open()).toEqual(ALL_OPEN);
    expect(log.events()).toEqual([]);
  });

  it('end-sessions waits for a login that is starting, and ends it too', async () => {
    const account = await addAccount(server);
    const holder = await server.pool.connect();
    try {
      await holder.query('BEGIN');
      // What `SsoService.start` holds until it commits its session.
      await holder.query('SELECT FROM users WHERE id = $1 FOR SHARE', [account.id]);
      const closed = act(account, 'end-sessions').then(({ status }) => status);
      await untilBlockedBy(server.pool, holder);
      await holder.query(
        `INSERT INTO sso_sessions
           (sid, browser_id, cookie_hash, user_id, auth_time_ms, amr, expires_at)
         VALUES ($1, $1, $2, $3, 1, '{pwd}', $4)`,
        [randomUUID(), randomUUID(), account.id, Date.now() + 60_000],
      );
      await holder.query('COMMIT');
      expect(await closed).toBe(303);
    } finally {
      holder.release(true);
    }
    const left = await server.pool.query('SELECT FROM sso_sessions WHERE user_id = $1', [
      account.id,
    ]);
    expect(left.rowCount).toBe(0);
  });
});

describe('disabling and enabling', () => {
  it('acts on one click, says so and logs it', async () => {
    const account = await addAccount(server);
    const log = captureLogs();
    for (const [action, disabled, notice] of [
      ['disable', true, 'User disabled. Their sessions were closed.'],
      ['enable', false, 'User enabled.'],
    ] as const) {
      const { headers } = await act(account, action).expect(303);
      expect(headers.location).toBe(`${pathOf(account)}?notice=${action}d`);
      expect((await admin.get(headers.location!)).text).toContain(`role="status">${notice}<`);
      expect((await users.findById(account.id))?.disabled).toBe(disabled);
    }
    expect(log.events()).toEqual([event('disable', account), event('enable', account)]);
    expect(log.lines().join()).not.toContain(account.email);
  });

  it('signs out an admin who disables themselves, without an error page', async () => {
    const { account, browser } = await signedIn({ isAdmin: true });
    const { headers } = await act(account, 'disable', {}, browser).expect(303);
    await browser.get(headers.location!).expect(303).expect('location', '/login');
    await users.setDisabled(account.id, true);
    await users.setAdmin(account.id, false);
  });
});

describe('closing sessions', () => {
  it('says so and logs it', async () => {
    const account = await addAccount(server);
    const log = captureLogs();
    const { headers } = await act(account, 'end-sessions').expect(303);
    expect(headers.location).toBe(`${pathOf(account)}?notice=sessions`);
    expect((await admin.get(headers.location!)).text).toContain('role="status">Sessions closed.<');
    expect(log.events()).toEqual([event('end-sessions', account)]);
  });
});

describe('resetting a password', () => {
  it('asks first, and changes nothing', async () => {
    const { account, open, ALL_OPEN } = await withEverything();
    const before = await users.findById(account.id);
    const log = captureLogs();
    const res = await act(account, 'reset-password').expect(200);
    expect(res.text).toContain('name="confirm"');
    expect(res.text).toContain(account.name);
    expect(res.text).not.toMatch(TEMPORARY);
    expect(res.text).not.toContain('You will be signed out');
    expect(res.headers['hx-push-url']).toBe(pathOf(account));
    expect(await users.findById(account.id)).toEqual(before);
    expect(await open()).toEqual(ALL_OPEN);
    expect(log.events()).toEqual([]);
  });

  it('shows the temporary password once, to be changed at the next sign-in', async () => {
    const account = await addAccount(server);
    const log = captureLogs();
    const res = await act(account, 'reset-password', { confirm: 'yes' }).expect(200);
    const password = TEMPORARY.exec(res.text)![1]!;
    expect(res.text.split(password)).toHaveLength(2);
    expect(res.headers['hx-push-url']).toBe(pathOf(account));
    const { mustChangePassword, temporaryUntil } = (await users.findById(account.id))!;
    expect(mustChangePassword).toBe(true);
    expect(res.text).toContain(
      `good until <time datetime="${new Date(temporaryUntil!).toISOString()}"`,
    );
    expect((await admin.get(pathOf(account))).text).not.toContain(password);
    expect(log.events()).toEqual([event('reset-password', account)]);
    expect(log.lines().join()).not.toContain(password);
    await login(openBrowser(server), account).expect(401);
    await login(openBrowser(server), { email: account.email, password })
      .expect(303)
      .expect('location', '/login/password');
  });

  it('keeps the session that resets its own password, and closes the others', async () => {
    const { account, browser } = await signedIn({ isAdmin: true });
    const elsewhere = openBrowser(server);
    await login(elsewhere, account).expect(303);
    const asked = await act(account, 'reset-password', {}, browser).expect(200);
    expect(asked.text).toContain('You stay signed in here');
    expect(asked.text).not.toContain('You will be signed out');
    const res = await act(account, 'reset-password', { confirm: 'yes' }, browser).expect(200);
    expect(res.text).toContain('This session stays open until then');
    expect(res.text).not.toContain('>Done</a>');
    await browser.get(pathOf(account)).expect(200);
    await elsewhere.get('/console').expect(303).expect('location', '/login');

    // As after a lost answer: the form is sent again.
    const again = await act(account, 'reset-password', { confirm: 'yes' }, browser).expect(200);
    const password = TEMPORARY.exec(again.text)![1]!;
    await browser.get(pathOf(account)).expect(200);
    const next = openBrowser(server);
    await login(next, { email: account.email, password })
      .expect(303)
      .expect('location', '/login/password');
    await changePassword(next, 'a password of my own').expect(303).expect('location', '/console');
    await users.setAdmin(account.id, false);
  });

  describe('and the cookie of the session that asked', () => {
    const MINUTES = 60_000;
    const later = (ms: number) => vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + ms });
    afterEach(async () => {
      vi.useRealTimers();
      await server.pool.query('UPDATE users SET is_admin = false WHERE id <> $1', [ada.id]);
    });
    const cookieOf = (res: { headers: Record<string, unknown> }): string =>
      /^author=[^;]+/.exec(String(res.headers['set-cookie']))![0];

    /** An administrator, as somebody who only has the cookie. */
    async function withCookie() {
      const account = await addAccount(server, { isAdmin: true });
      const cookie = cookieOf(await login(openBrowser(server), account).expect(303));
      const send = (value: string, form: object) =>
        act(account, 'reset-password', form, openBrowser(server).set('cookie', value));
      const reset = async (value: string) =>
        cookieOf(await send(value, { confirm: 'yes' }).expect(200, TEMPORARY));
      const opens = async (value: string) =>
        (await openBrowser(server).get(pathOf(account)).set('cookie', value)).status === 200;
      return { account, cookie, reset, opens };
    }

    it('replaces it, and the old one opens the session for 5 minutes', async () => {
      const { cookie, reset, opens } = await withCookie();
      const next = await reset(cookie);
      expect(next).not.toBe(cookie);
      later(5 * MINUTES - 1000);
      expect(await opens(cookie)).toBe(true);
      later(1000);
      expect(await opens(cookie)).toBe(false);
      expect(await opens(next)).toBe(true);
    });

    it('lets who lost the answer reset again with the old one, which gets no more time', async () => {
      const { cookie, reset, opens } = await withCookie();
      const lost = await reset(cookie);
      later(3 * MINUTES);
      const next = await reset(cookie);
      expect(await opens(lost)).toBe(false);
      later(2 * MINUTES - 1000);
      expect(await opens(cookie)).toBe(true);
      later(1000);
      expect(await opens(cookie)).toBe(false);
      expect(await opens(next)).toBe(true);
    });

    // Who sends the new one did get the answer, and the old one may be a stolen copy.
    it('stops opening the session with the old one once the new one is used', async () => {
      const { account, cookie, reset, opens } = await withCookie();
      const next = await reset(cookie);
      expect(await opens(cookie)).toBe(true);
      expect(await opens(next)).toBe(true);
      expect(await opens(cookie)).toBe(false);
      const before = await users.findById(account.id);
      await act(
        account,
        'reset-password',
        { confirm: 'yes' },
        openBrowser(server).set('cookie', cookie),
      ).expect(401);
      expect(await users.findById(account.id)).toEqual(before);
      expect(await opens(next)).toBe(true);
      // It still leads to what a logout has to end.
      await openBrowser(server).post('/logout').set('cookie', cookie).expect(200);
      expect(await opens(next)).toBe(false);
    });

    it('forgets the old one when the new one comes back', async () => {
      const { cookie, reset, opens } = await withCookie();
      const next = await reset(cookie);
      const last = await reset(next);
      expect(await opens(cookie)).toBe(false);
      expect(await opens(next)).toBe(true);
      expect(await opens(last)).toBe(true);
    });

    it('lets the old one end the session, also after that time', async () => {
      const { cookie, reset, opens } = await withCookie();
      const next = await reset(cookie);
      later(6 * MINUTES);
      await openBrowser(server).post('/logout').set('cookie', cookie).expect(200);
      expect(await opens(next)).toBe(false);
    });

    it('gives no time to a cookie that a login replaced', async () => {
      const { account, cookie, opens } = await withCookie();
      const next = cookieOf(await login(openBrowser(server).set('cookie', cookie), account));
      expect(await opens(cookie)).toBe(false);
      expect(await opens(next)).toBe(true);
    });
  });

  it('ends every session once the administrator says the password is copied', async () => {
    const { account, browser } = await signedIn({ isAdmin: true });
    const sidOf = async (): Promise<string[]> => {
      const sql = 'SELECT sid FROM sso_sessions WHERE user_id = $1';
      return (await server.pool.query<{ sid: string }>(sql, [account.id])).rows.map(r => r.sid);
    };
    const before = await sidOf();
    const res = await act(account, 'reset-password', { confirm: 'yes' }, browser).expect(200);
    const password = TEMPORARY.exec(res.text)![1]!;
    // Under a new sid: what was being issued under the old one is refused.
    expect(await sidOf()).toHaveLength(1);
    expect(await sidOf()).not.toEqual(before);
    expect(res.text).toMatch(
      new RegExp(`<form[^>]*action="${pathOf(account)}/end-sessions" hx-sync="this:drop">`),
    );
    expect(res.text).toContain('I have copied it: sign in again');

    const elsewhere = openBrowser(server);
    await login(elsewhere, { email: account.email, password }).expect(303);
    const { headers } = await act(account, 'end-sessions', {}, browser).expect(303);
    await browser.get(headers.location!).expect(303).expect('location', '/login');
    await browser.get('/console').expect(303).expect('location', '/login');
    expect(await sidOf()).toEqual([]);
    const next = openBrowser(server);
    await login(next, { email: account.email, password })
      .expect(303)
      .expect('location', '/login/password');
    await users.setAdmin(account.id, false);
  });

  it('does nothing when the asking session is no longer the one it was', async () => {
    const { account, browser } = await signedIn({ isAdmin: true });
    const before = await users.findById(account.id);
    const find = users.findById.bind(users);
    let reads = 0;
    vi.spyOn(users, 'findById').mockImplementation(async id => {
      // The second read is the handler's, after the guard: as after an overlapping reset.
      if (++reads === 2) {
        const sql = 'UPDATE sso_sessions SET sid = $2 WHERE user_id = $1';
        await server.pool.query(sql, [account.id, randomUUID()]);
      }
      return find(id);
    });
    const res = await act(account, 'reset-password', { confirm: 'yes' }, browser).expect(409);
    vi.restoreAllMocks();
    expect(res.text).not.toMatch(TEMPORARY);
    expect(await users.findById(account.id)).toEqual(before);
    await browser.get(pathOf(account)).expect(200);
    await users.setAdmin(account.id, false);
  });

  /** Runs `run` after the guard let the next request in, before its handler reads the user. */
  function afterTheGuard(run: () => Promise<unknown>): void {
    const find = users.findById.bind(users);
    let reads = 0;
    vi.spyOn(users, 'findById').mockImplementation(async id => {
      if (++reads === 2) await run();
      return find(id);
    });
  }

  it('does nothing when the asking session expires meanwhile', async () => {
    const { account, browser } = await signedIn({ isAdmin: true });
    const before = await users.findById(account.id);
    afterTheGuard(() =>
      server.pool.query('UPDATE sso_sessions SET expires_at = $2 WHERE user_id = $1', [
        account.id,
        Date.now() - 1,
      ]),
    );
    const res = await act(account, 'reset-password', { confirm: 'yes' }, browser).expect(409);
    vi.restoreAllMocks();
    expect(res.text).not.toMatch(TEMPORARY);
    expect(await users.findById(account.id)).toEqual(before);
    await login(openBrowser(server), account).expect(303).expect('location', '/console');
    await users.setAdmin(account.id, false);
  });

  it('does nothing when a login with a temporary password restricts that session meanwhile', async () => {
    const { account, browser } = await signedIn({ isAdmin: true });
    const first = await act(account, 'reset-password', { confirm: 'yes' }, browser).expect(200);
    const password = TEMPORARY.exec(first.text)![1]!;
    const before = await users.findById(account.id);
    afterTheGuard(() => login(browser, { email: account.email, password }).expect(303));
    const res = await act(account, 'reset-password', { confirm: 'yes' }, browser).expect(409);
    vi.restoreAllMocks();
    expect(res.text).not.toMatch(TEMPORARY);
    expect(await users.findById(account.id)).toEqual(before);
    await login(openBrowser(server), { email: account.email, password })
      .expect(303)
      .expect('location', '/login/password');
    await users.setAdmin(account.id, false);
  });

  it("keeps Done on the page of another user's reset", async () => {
    const account = await addAccount(server);
    const { text } = await act(account, 'reset-password', { confirm: 'yes' }).expect(200);
    expect(text).toContain(`href="${pathOf(account)}">Done</a>`);
    expect(text).not.toContain('I have copied it');
  });

  it('closes its own tokens and unused codes all the same', async () => {
    const { account, browser, open } = await withEverything();
    await users.setAdmin(account.id, true);
    await act(account, 'reset-password', { confirm: 'yes' }, browser).expect(200);
    expect(await open()).toEqual({ sessions: 1, codes: 0, revoked: 1 });
    await users.setAdmin(account.id, false);
  });

  it('writes nothing over a password that was changed meanwhile', async () => {
    const { account, open, ALL_OPEN } = await withEverything();
    const passwords = server.app.get(PasswordService);
    const hash = passwords.hash.bind(passwords);
    vi.spyOn(passwords, 'hash').mockImplementationOnce(async password => {
      await setPassword(server.pool, account.id, 'changed meanwhile', false);
      return hash(password);
    });
    const log = captureLogs();
    const res = await act(account, 'reset-password', { confirm: 'yes' }).expect(409);
    expect(res.text).toMatch(/role="alert"[^>]*autofocus/);
    expect(res.text).toContain('was changed meanwhile');
    expect(res.text).not.toMatch(TEMPORARY);
    expect(res.headers['hx-push-url']).toBe(pathOf(account));
    expect(await users.findById(account.id)).toMatchObject({
      passwordHash: 'changed meanwhile',
      mustChangePassword: false,
    });
    expect(await open()).toEqual(ALL_OPEN);
    expect(log.events()).toEqual([]);
  });

  it('shows one password for two resets at once, and it works', async () => {
    const account = await addAccount(server);
    const passwords = server.app.get(PasswordService);
    const hash = passwords.hash.bind(passwords);
    const bothRead = Promise.withResolvers<void>();
    let arrived = 0;
    vi.spyOn(passwords, 'hash').mockImplementation(async password => {
      if (++arrived === 2) bothRead.resolve();
      await bothRead.promise;
      return hash(password);
    });
    const both = await Promise.all(
      [1, 2].map(() => act(account, 'reset-password', { confirm: 'yes' })),
    );
    vi.restoreAllMocks();
    expect(both.map(({ status }) => status).sort()).toEqual([200, 409]);
    const password = TEMPORARY.exec(both.find(({ status }) => status === 200)!.text)![1]!;
    await login(openBrowser(server), { email: account.email, password })
      .expect(303)
      .expect('location', '/login/password');
  });

  it('sends the confirmation once', async () => {
    const account = await addAccount(server);
    const { text } = await act(account, 'reset-password').expect(200);
    expect(text).toMatch(/<form[^>]*reset-password" hx-sync="this:drop">/);
  });
});

describe('what is refused, or only asked', () => {
  /** A reset whose password somebody replaces while the new one is hashed. */
  const resetTooLate = async () => {
    const account = await addAccount(server);
    vi.spyOn(server.app.get(PasswordService), 'hash').mockImplementationOnce(async () => {
      await setPassword(server.pool, account.id, 'changed meanwhile', false);
      return 'too late';
    });
    return act(account, 'reset-password', { confirm: 'yes' });
  };

  it.each<[string, number, () => PromiseLike<{ status: number }>]>([
    ['the last administrator disables themselves', 409, () => act(ada, 'disable')],
    ['the last one stops being one', 409, () => act(ada, 'admin', { admin: 'revoke' })],
    ['the form says neither grant nor revoke', 400, () => act(ada, 'admin')],
    ['the email is taken', 409, () => post('/console/users', { name: 'X', email: ada.email })],
    ['the email is wrong', 400, () => post('/console/users', { name: 'X', email: 'x' })],
    ['a reset only asks to confirm', 200, () => act(ada, 'reset-password')],
    ['the password was changed meanwhile', 409, resetTooLate],
  ])('leaves no event when %s', async (_, status, run) => {
    const before = await eventsIn(server.pool);
    expect((await run()).status).toBe(status);
    expect(await eventsIn(server.pool)).toEqual(before);
  });
});

describe('administrators', () => {
  it('grants and removes on one click', async () => {
    const { account, browser } = await signedIn();
    const log = captureLogs();
    await browser.get('/console/users').expect(403);
    const granted = await act(account, 'admin', { admin: 'grant' }).expect(303);
    expect(granted.headers.location).toBe(`${pathOf(account)}?notice=granted`);
    await browser.get('/console/users').expect(200);
    const removed = await act(account, 'admin', { admin: 'revoke' }).expect(303);
    expect(removed.headers.location).toBe(`${pathOf(account)}?notice=revoked`);
    // At once: the session goes on, the console does not.
    await browser.get('/console/users').expect(403);
    await post('/console/users', { name: 'X', email: 'x@example.com' }, browser).expect(403);
    expect(
      (await server.pool.query('SELECT FROM sso_sessions WHERE user_id = $1', [account.id]))
        .rowCount,
    ).toBe(1);
    expect(log.events()).toEqual([event('grant-admin', account), event('revoke-admin', account)]);
  });

  it('leads who removes themselves to the sign-in page, not to a refusal', async () => {
    const { account, browser } = await signedIn({ isAdmin: true });
    await act(account, 'admin', { admin: 'revoke' }, browser)
      .expect(303)
      .expect('location', '/login');
    await browser.get('/login').expect(200, /You are signed in/);
  });

  it('refuses a form that says neither', async () => {
    const account = await addAccount(server);
    for (const form of [{}, { admin: 'yes' }]) await act(account, 'admin', form).expect(400);
    expect((await users.findById(account.id))?.isAdmin).toBe(false);
  });

  it.each([
    ['disable', {}, /cannot be disabled/],
    ['admin', { admin: 'revoke' }, /cannot stop being an administrator/],
  ])('refuses to %s the last admin and says why', async (action, form, why) => {
    const log = captureLogs();
    const res = await act(ada, action, form).expect(409);
    expect(res.text).toMatch(why);
    expect(res.text).toContain('only administrator who can sign in');
    expect(res.text).toMatch(/role="alert"[^>]*autofocus/);
    expect(res.text).not.toContain('role="status"');
    expect(res.headers['hx-push-url']).toBe(pathOf(ada));
    expect(await users.findById(ada.id)).toMatchObject({ isAdmin: true, disabled: false });
    expect(log.events()).toEqual([]);
    await admin.get('/console/users').expect(200);
  });

  it.each([
    ['disable', {}],
    ['admin', { admin: 'revoke' }],
  ])('leaves one active admin when two %s each other at once', async (action, form) => {
    const other = await signedIn({ isAdmin: true });
    const holder = await server.pool.connect();
    let statuses: number[];
    try {
      await holder.query('BEGIN');
      // The lock of the last-admin rule: both requests are past the guard when they reach it.
      await holder.query(`SELECT pg_advisory_xact_lock('users'::regclass::oid::bigint)`);
      const both = Promise.all([
        act(other.account, action, form).then(({ status }) => status),
        act(ada, action, form, other.browser).then(({ status }) => status),
      ]);
      await vi.waitFor(async () => {
        expect(await untilBlockedBy(server.pool, holder)).toHaveLength(2);
      });
      await holder.query('COMMIT');
      statuses = await both;
    } finally {
      holder.release(true);
    }
    expect(statuses.sort()).toEqual([303, 409]);
    const { rows } = await server.pool.query<{ id: string }>(
      'SELECT id FROM users WHERE is_admin AND NOT disabled',
    );
    expect(rows).toHaveLength(1);
    // Back to Ada alone, signed in.
    await server.pool.query('UPDATE users SET is_admin = id = $1, disabled = false', [ada.id]);
    admin = openBrowser(server);
    await login(admin, ada).expect(303);
  });
});
