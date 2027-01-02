import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { Logger } from '@nestjs/common';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { addApp, authorizeUrl } from '../../test/apps.js';
import {
  type Account,
  addAccount,
  type Browser,
  changePassword,
  continuation,
  login,
  openBrowser,
} from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureLogs, captureWarnings } from '../../test/logs.js';
import { expectPageLimit } from '../../test/page-limit.js';
import { setPassword } from '../../test/passwords.js';
import { AuditLog } from '../audit/audit-log.js';
import { inTransaction } from '../db/pool.js';
import { newOpaque } from '../opaque.js';
import { SsoService } from '../sso/sso.service.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import { UsersRepository } from '../users/users.repository.js';
import { MIN_PASSWORD_LENGTH } from '../users/passwords.js';

const NEW_PASSWORD = 'a brand new passphrase';
const START_AGAIN = /Start again from your app/;

let server: TestServer;
let users: UsersRepository;
let passwords: PasswordService;
beforeAll(async () => {
  server = await startServer();
  users = server.app.get(UsersRepository);
  passwords = server.app.get(PasswordService);
  // Without one, /login sends a new visitor to /setup (setup.int.spec.ts).
  await addAccount(server, { isAdmin: true });
});
afterAll(() => server.close());
afterEach(() => {
  vi.restoreAllMocks();
});

const open = () => openBrowser(server);
const sessionsOf = async ({ id }: Account) =>
  (await server.pool.query('SELECT * FROM sso_sessions WHERE user_id = $1', [id])).rows;
const cookiesOf = (res: { headers: Record<string, unknown> }) =>
  (res.headers['set-cookie'] ?? []) as string[];

/** The id of a request that an app just made. */
async function newRequest(): Promise<string> {
  const { headers } = await open()
    .get(authorizeUrl(await addApp(server)))
    .expect(303);
  return String(headers.location).replace('/login?request=', '');
}

async function withTemporaryPassword(): Promise<{ account: Account; browser: Browser }> {
  const account = await addAccount(server, { mustChangePassword: true });
  const browser = open();
  await login(browser, account).expect(303).expect('location', '/login/password');
  return { account, browser };
}

describe('GET /login', () => {
  it('is where the root of the server leads', async () => {
    await open().get('/').expect(303).expect('location', '/login');
  });

  it('shows a form that works without JavaScript', async () => {
    const { text } = await open().get('/login').expect(200);
    expect(text).toContain('<form method="post" action="/login">');
    expect(text).toMatch(/name="email"[^>]*autocomplete="username"/);
    expect(text).toMatch(/name="password"[^>]*autocomplete="current-password"/);
    expect(text).not.toMatch(/<script|name="request"|class="error"/);
  });

  it.each([
    ['a short id', 'request=gone'],
    ['an unknown id', `request=${newOpaque()}`],
    ['an empty id', 'request='],
    ['a repeated id', `request=${newOpaque()}&request=${newOpaque()}`],
    ['markup', `request=${encodeURIComponent('"><script>')}`],
  ])('shows "Start again from your app" for %s', async (_, query) => {
    const res = await open().get(`/login?${query}`).expect(400, START_AGAIN);
    expect(res.text).not.toContain('<form');
    expect(res.text).not.toContain('<script>');
  });
});

describe('POST /login', () => {
  it('signs an admin in and goes to the console', async () => {
    const browser = open();
    const res = await login(browser, await addAccount(server, { isAdmin: true }));
    expect([res.status, res.headers.location]).toEqual([303, '/console']);
    expect(cookiesOf(res)).toEqual([
      expect.stringMatching(/^author=[A-Za-z0-9_-]{43}; Path=\/; HttpOnly; SameSite=Lax$/),
    ]);
    await browser.get('/login').expect(303).expect('location', '/console');
  });

  it('tells any other user that they are signed in', async () => {
    const browser = open();
    await login(browser, await addAccount(server))
      .expect(303)
      .expect('location', '/login');
    const page = await browser.get('/login').expect(200);
    expect(page.text).toContain('You are signed in');
    expect(page.text).not.toContain('<form');
    expect(page.text).toContain('<a href="/end-session">Sign out</a>');
  });

  it('accepts the email in any case, with spaces around it', async () => {
    const { email, password } = await addAccount(server);
    await login(open(), { email: `  ${email.toUpperCase()} `, password }).expect(303);
  });

  it('answers the same page for unknown email, wrong password and disabled user', async () => {
    const [known, disabled] = [await addAccount(server), await addAccount(server)];
    await users.setDisabled(disabled.id, true);
    const answer = async (email: string, password: string) => {
      const res = await login(open(), { email, password });
      expect(cookiesOf(res)).toEqual([]);
      const headers = Object.keys(res.headers).sort();
      return { status: res.status, headers, body: res.text.replaceAll(email, '<email>') };
    };
    const expected = await answer(known.email, 'wrong password');
    expect(expected.status).toBe(401);
    expect(expected.body).toContain('value="<email>"');
    expect(expected.body).toContain('class="error"');
    expect(await answer('nobody@example.com', 'wrong password')).toEqual(expected);
    expect(await answer('not-an-email', 'wrong password')).toEqual(expected);
    expect(await answer('nul\u0000@example.com', 'wrong password')).toMatchObject({ status: 401 });
    expect(await answer(disabled.email, disabled.password)).toEqual(expected);
    expect(await answer(known.email, '')).toEqual(expected);
  });

  it('does the work of a password check when there is no such user', async () => {
    const dummy = vi.spyOn(passwords, 'verifyDummy');
    for (const email of ['nobody@example.com', 'not-an-email', 'nul\u0000@example.com']) {
      await login(open(), { email, password: 'x' }).expect(401);
    }
    expect(dummy).toHaveBeenCalledTimes(3);
  });

  it('answers a 2000-character password like any wrong one', async () => {
    const { email } = await addAccount(server);
    const wrong = await login(open(), { email, password: 'wrong' }).expect(401);
    const long = await login(open(), { email, password: 'x'.repeat(2000) }).expect(401);
    expect(long.text).toBe(wrong.text);
  });

  it('keeps the typed email, escaped, and never the password', async () => {
    const res = await login(open(), { email: '"><b>', password: 'do-not-show-me' }).expect(401);
    expect(res.text).toContain('value="&quot;&gt;&lt;b&gt;"');
    expect(res.text).not.toMatch(/<b>|do-not-show-me/);
  });

  it('counts a repeated field as missing', async () => {
    const { email, password } = await addAccount(server);
    const res = await open()
      .post('/login')
      .type('form')
      .send({ email, password: [password, password] });
    expect(res.status).toBe(401);
  });

  it('refuses a cross-site post', async () => {
    const account = await addAccount(server);
    await login(open(), account).set('origin', 'https://evil.example').expect(403);
    expect(await sessionsOf(account)).toEqual([]);
  });

  it('issues a new cookie and keeps the sid when the same user logs in again', async () => {
    const account = await addAccount(server);
    const browser = open();
    const first = cookiesOf(await login(browser, account));
    const [{ sid }] = await sessionsOf(account);
    const second = cookiesOf(await login(browser, account));
    expect(second).not.toEqual(first);
    expect(await sessionsOf(account)).toMatchObject([{ sid }]);
  });

  it('ends the session of the user who was signed in before', async () => {
    const [ada, eve] = [await addAccount(server), await addAccount(server)];
    const browser = open();
    await login(browser, ada).expect(303);
    await login(browser, eve).expect(303);
    expect(await sessionsOf(ada)).toEqual([]);
    expect(await sessionsOf(eve)).toHaveLength(1);
  });

  it('carries the request id through a failed login, and refuses any other', async () => {
    const account = await addAccount(server);
    const request = await newRequest();
    const failed = await login(open(), { ...account, password: 'wrong' }, { request }).expect(401);
    expect(failed.text).toContain(`<input type="hidden" name="request" value="${request}">`);
    for (const other of ['gone', '', newOpaque()]) {
      await login(open(), account, { request: other }).expect(400, START_AGAIN);
    }
    expect(await sessionsOf(account)).toEqual([]);
  });

  it('logs login.succeeded and login.failed with the address, without the email or password', async () => {
    const [ada, blocked] = [await addAccount(server), await addAccount(server)];
    await users.setDisabled(blocked.id, true);
    const log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => {});
    const ip = '2001:db8:7::1';
    const stored = { at: expect.any(String), auditId: expect.any(String) };
    const from = (typed: Parameters<typeof login>[1]) =>
      login(open(), typed).set('x-forwarded-for', ip);
    await from(ada).expect(303);
    await from({ ...ada, password: 'wrong password' }).expect(401);
    await from({ email: 'nobody@example.com', password: 'wrong password' }).expect(401);
    await from(blocked).expect(401);
    await server.app.get(AuditLog).settled();
    const lines = log.mock.calls.map(([line]) => String(line));
    expect(lines.map(line => JSON.parse(line))).toEqual([
      { event: 'login.succeeded', userId: ada.id, ip, ...stored },
      { event: 'login.failed', reason: 'wrong_password', userId: ada.id, ip, ...stored },
      { event: 'login.failed', reason: 'unknown_user', ip, ...stored },
      { event: 'login.failed', reason: 'disabled', userId: blocked.id, ip, ...stored },
    ]);
    expect(lines.join()).not.toMatch(/@example\.com|wrong password/);
    expect(lines.join()).not.toContain(ada.password);
  });
});

describe('a login that races a change of the account', () => {
  const ip = expect.any(String);
  /** Runs `change` after the password was verified and before the session starts. */
  const during = (change: () => Promise<unknown>, newHash?: string) =>
    vi.spyOn(passwords, 'verifyAndRehash').mockImplementationOnce(async () => {
      await change();
      return { ok: true, ...(newHash !== undefined && { newHash }) };
    });
  const failures = () => captureWarnings(server, 'login.failed');

  it('stores an upgraded hash, and nothing else', async () => {
    const account = await addAccount(server, { mustChangePassword: true });
    during(async () => {}, 'upgraded');
    await login(open(), account).expect(303);
    expect(await users.findById(account.id)).toMatchObject({
      passwordHash: 'upgraded',
      mustChangePassword: true,
    });
  });

  it('never restores the old password over a reset', async () => {
    const account = await addAccount(server);
    during(() => setPassword(server.pool, account.id, 'reset', true), 'upgraded');
    await login(open(), account).expect(401);
    expect(await users.findById(account.id)).toMatchObject({
      passwordHash: 'reset',
      mustChangePassword: true,
    });
    expect(await sessionsOf(account)).toEqual([]);
  });

  it('gives nothing to a temporary password that was just replaced by another', async () => {
    const account = await addAccount(server, { mustChangePassword: true });
    const second = await passwords.hash('second temporary');
    const events = failures();
    during(async () => {
      await setPassword(server.pool, account.id, second, true);
      await inTransaction(server.pool, client =>
        server.app.get(SsoService).endAllForUser(account.id, client),
      );
    });
    const res = await login(open(), account).expect(401);
    expect(cookiesOf(res)).toEqual([]);
    expect(await sessionsOf(account)).toEqual([]);
    expect(await events()).toEqual([
      { event: 'login.failed', reason: 'wrong_password', userId: account.id, ip },
    ]);
    await login(open(), { ...account, password: 'second temporary' }).expect(303);
  });

  it('answers like a wrong password when the user was just disabled', async () => {
    const account = await addAccount(server);
    const wrong = await login(open(), { ...account, password: 'wrong' }).expect(401);
    await server.app.get(AuditLog).settled(); // its line too
    const events = failures();
    during(() => users.setDisabled(account.id, true));
    const res = await login(open(), account).expect(401);
    expect(res.text).toBe(wrong.text);
    expect(cookiesOf(res)).toEqual([]);
    expect(await events()).toEqual([
      { event: 'login.failed', reason: 'disabled', userId: account.id, ip },
    ]);
  });

  it('checks again once, and gives up when the account changes again', async () => {
    const account = await addAccount(server);
    const events = failures();
    during(() => setPassword(server.pool, account.id, 'one', false));
    during(() => setPassword(server.pool, account.id, 'two', false));
    await login(open(), account).expect(401);
    expect(await sessionsOf(account)).toEqual([]);
    expect(await events()).toEqual([
      { event: 'login.failed', reason: 'account_changed', userId: account.id, ip },
    ]);
  });

  it.each([false, true])(
    'lets two simultaneous logins in while the hash is upgraded (temporary: %s)',
    async mustChangePassword => {
      const account = await addAccount(server, { mustChangePassword });
      const { password, passwordHash: old } = account;
      const verify = passwords.verifyAndRehash.bind(passwords);
      const both = Promise.withResolvers<void>();
      let waiting = 0;
      // Both verify the old hash before either stores its new one.
      vi.spyOn(passwords, 'verifyAndRehash').mockImplementation(async (hash, typed) => {
        if (hash !== old) return verify(hash, typed);
        const newHash = await passwords.hash(typed);
        if (++waiting === 2) both.resolve();
        await both.promise;
        return { ok: true, newHash };
      });
      const browsers = [open(), open()];
      const results = await Promise.all(browsers.map(browser => login(browser, account)));
      expect(results.map(res => res.status)).toEqual([303, 303]);
      expect(await sessionsOf(account)).toHaveLength(2);
      const stored = await users.findById(account.id);
      expect(stored?.passwordHash).not.toBe(old);
      expect(await passwords.verify(stored!.passwordHash, password)).toBe(true);
      const page = mustChangePassword ? '/login/password' : '/login';
      for (const browser of browsers) await browser.get(page).expect(200);
    },
  );
});

describe('a temporary password', () => {
  const WEEK = 7 * 24 * 3_600_000;
  const later = (ms: number) => vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + ms });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('works for 7 days, and then gets what a wrong one gets', async () => {
    const account = await addAccount(server, { mustChangePassword: true });
    later(WEEK - 1000);
    await login(open(), account).expect(303).expect('location', '/login/password');
    later(1000);
    const events = captureWarnings(server, 'login.failed');
    const checked = vi.spyOn(passwords, 'verifyAndRehash');
    const wrong = await login(open(), { ...account, password: 'wrong password' }).expect(401);
    const expired = await login(open(), account).expect(401);
    expect(expired.text).toBe(wrong.text);
    expect(Object.keys(expired.headers)).toEqual(Object.keys(wrong.headers));
    expect(checked).toHaveBeenCalledTimes(2); // the same work for both
    const event = { event: 'login.failed', userId: account.id, ip: expect.any(String) as string };
    expect(await events()).toEqual([
      { ...event, reason: 'wrong_password' },
      { ...event, reason: 'temporary_expired' },
    ]);
  });

  it('does not limit the password that the user chose with it', async () => {
    const { account, browser } = await withTemporaryPassword();
    await changePassword(browser, NEW_PASSWORD).expect(303);
    later(WEEK);
    await login(open(), { ...account, password: NEW_PASSWORD }).expect(303);
  });

  // Somebody may write `must_change_password` by hand, in a recovery.
  it('does not expire without a time', async () => {
    const account = await addAccount(server);
    await server.pool.query('UPDATE users SET must_change_password = true WHERE id = $1', [
      account.id,
    ]);
    later(100 * WEEK);
    await login(open(), account).expect(303).expect('location', '/login/password');
  });
});

describe('the limit of the login pages', () => {
  it('answers one address 600 times per minute, and what other sites cause apart', async () => {
    await expectPageLimit(server, '10.4.0.1', [
      ['get', '/login'],
      ['get', '/login/password'],
      ['post', '/login/confirm'],
    ]);
    await open().get('/login').expect(200); // another address
    const account = await addAccount(server);
    await login(open(), account).set('x-forwarded-for', '10.4.0.1').expect(303); // its own limits
  });
});

describe('/login/password', () => {
  it('makes a user with a temporary password change it before anything else', async () => {
    const { account, browser } = await withTemporaryPassword();
    await browser.get('/console').expect(303).expect('location', '/login');
    const page = await browser.get('/login/password').expect(200);
    expect(page.text).toMatch(/name="password"[^>]*autocomplete="new-password"/);
    expect(page.text).toContain(`value="${account.email}" autocomplete="username"`);

    const changed = await changePassword(browser, NEW_PASSWORD).expect(303);
    expect(changed.headers.location).toBe('/login');
    expect(cookiesOf(changed)).toHaveLength(1);
    expect(await sessionsOf(account)).toMatchObject([{ restricted: false }]);
    await browser.get('/login').expect(200, /You are signed in/);
    await browser.get('/login/password').expect(303).expect('location', '/login');

    await login(open(), account).expect(401); // the temporary password is gone
    await login(open(), { ...account, password: NEW_PASSWORD }).expect(303);
  });

  it('ends every other session of the user', async () => {
    const { account, browser } = await withTemporaryPassword();
    const other = open();
    await login(other, account).expect(303);
    await changePassword(browser, NEW_PASSWORD).expect(303);
    expect(await sessionsOf(account)).toHaveLength(1);
    await changePassword(other, 'yet another passphrase').expect(303).expect('location', '/login');
    await login(open(), { ...account, password: NEW_PASSWORD }).expect(303);
  });

  it('keeps the temporary password when the sessions cannot be ended', async () => {
    const { account, browser } = await withTemporaryPassword();
    vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const log = vi.spyOn(Logger.prototype, 'log');
    // It fails in the transaction it was given, or else in one of its own.
    vi.spyOn(PgRefreshTokenStore.prototype, 'revokeSubject').mockRejectedValueOnce(
      new Error('database gone'),
    );
    await changePassword(browser, NEW_PASSWORD).expect(500);
    expect(await users.findById(account.id)).toMatchObject({ mustChangePassword: true });
    expect(await sessionsOf(account)).toMatchObject([{ restricted: true }]);
    expect(log.mock.calls.join()).not.toContain('password.changed');
    await changePassword(browser, NEW_PASSWORD).expect(303); // and the form may be sent again
    expect(log.mock.calls.join()).toContain('password.changed');
  });

  it('says how long the password must be', async () => {
    const { browser } = await withTemporaryPassword();
    const page = await browser.get('/login/password').expect(200);
    expect(page.text).toContain(`${MIN_PASSWORD_LENGTH} to 64 characters.`);
  });

  it('refuses a new password of 14 characters and accepts one of 15', async () => {
    const { account, browser } = await withTemporaryPassword();
    const short = await changePassword(browser, 'fourteen chars').expect(400);
    expect(short.text).toContain('at least 15 characters');
    expect(await users.findById(account.id)).toMatchObject({ mustChangePassword: true });
    await changePassword(browser, 'fifteen letters').expect(303);
  });

  // The minimum is for new passwords: one chosen before it was raised still opens the account.
  it('still signs in a user whose stored password is shorter than the minimum', async () => {
    const account = await addAccount(server);
    await setPassword(
      server.pool,
      account.id,
      await server.app.get(PasswordService).hash('short one'),
      false,
    );
    await login(open(), { ...account, password: 'short one' }).expect(303);
  });

  it('refuses the temporary password as the new one', async () => {
    const { account, browser } = await withTemporaryPassword();
    const res = await changePassword(browser, account.password).expect(400);
    expect(res.text).toContain('id="password-error"');
    expect(res.text).not.toContain(account.password);
    expect(await users.findById(account.id)).toMatchObject({ mustChangePassword: true });
  });

  it.each(['short', '', 'x'.repeat(65)])('refuses a new password of the policy: %j', async bad => {
    const { account, browser } = await withTemporaryPassword();
    const res = await changePassword(browser, bad).expect(400);
    expect(res.text).toContain('id="password-error"');
    expect(await sessionsOf(account)).toMatchObject([{ restricted: true }]);
  });

  it('keeps the request id until the password is changed', async () => {
    const request = await newRequest();
    const account = await addAccount(server, { mustChangePassword: true });
    const browser = open();
    const next = `/login/password?request=${request}`;
    await login(browser, account, { request }).expect(303).expect('location', next);
    const field = `<input type="hidden" name="request" value="${request}">`;
    expect((await browser.get(next).expect(200)).text).toContain(field);
    expect((await changePassword(browser, 'short', { request }).expect(400)).text).toContain(field);
    for (const other of ['gone', newOpaque()]) {
      await browser.get(`/login/password?request=${other}`).expect(400, START_AGAIN);
      await changePassword(browser, NEW_PASSWORD, { request: other }).expect(400, START_AGAIN);
    }
    expect(await users.findById(account.id)).toMatchObject({ mustChangePassword: true });
    const changed = await changePassword(browser, NEW_PASSWORD, { request }).expect(200);
    expect(continuation(changed)).toBe(`/login?request=${request}`);
    await browser
      .get(continuation(changed))
      .expect(303)
      .expect('location', /^https:\/\/app\.example\/cb\?code=/);
  });

  it('goes to the login page without a restricted session, with the request', async () => {
    const request = await newRequest();
    const browser = open();
    await browser.get('/login/password').expect(303).expect('location', '/login');
    await browser
      .get(`/login/password?request=${request}`)
      .expect(303)
      .expect('location', `/login?request=${request}`);
    // A form for an app never redirects to where that may go on to the app.
    const refused = await changePassword(browser, NEW_PASSWORD, { request }).expect(200);
    expect(continuation(refused)).toBe(`/login?request=${request}`);
    expect(refused.text).not.toContain('You are signed in');
    await browser.get(continuation(refused)).expect(200, /<form/);
    const account = await addAccount(server);
    await login(browser, account).expect(303); // a full session is not enough either
    await changePassword(browser, NEW_PASSWORD).expect(303).expect('location', '/login');
    await login(open(), account).expect(303);
  });

  it('is closed to the holder of a temporary password that was replaced', async () => {
    // No endAllForUser: the session must be worthless as soon as the password is another.
    const { account, browser } = await withTemporaryPassword();
    const second = await passwords.hash('second temporary');
    await setPassword(server.pool, account.id, second, true);
    await browser.get('/login/password').expect(303).expect('location', '/login');
    await changePassword(browser, NEW_PASSWORD).expect(303).expect('location', '/login');
    expect(await users.findById(account.id)).toMatchObject({
      passwordHash: second,
      mustChangePassword: true,
    });
    await browser.get('/login').expect(200, /<form/);
  });

  it('is closed also when the replacement lands between reading the session and the user', async () => {
    const { account, browser } = await withTemporaryPassword();
    const second = await passwords.hash('second temporary');
    const findById = users.findById.bind(users);
    vi.spyOn(users, 'findById').mockImplementationOnce(async id => {
      await setPassword(server.pool, id, second, true);
      return findById(id);
    });
    await changePassword(browser, 'second temporary').expect(303).expect('location', '/login');
    expect((await findById(account.id))?.passwordHash).toBe(second);
  });

  it('logs password.changed once, and then the login, without the password', async () => {
    const { account, browser } = await withTemporaryPassword();
    const log = captureLogs();
    await changePassword(browser, 'short').expect(400);
    await changePassword(browser, NEW_PASSWORD).expect(303);
    const any = expect.any(String);
    const fields = { userId: account.id, at: any, ip: any, auditId: any };
    expect(log.raw()).toEqual([
      { event: 'password.changed', ...fields },
      { event: 'login.succeeded', ...fields },
    ]);
  });

  it('never overwrites a password that was reset meanwhile', async () => {
    const { account, browser } = await withTemporaryPassword();
    vi.spyOn(passwords, 'hash').mockImplementationOnce(async () => {
      await setPassword(server.pool, account.id, 'reset again', true);
      return 'chosen';
    });
    await changePassword(browser, NEW_PASSWORD).expect(303).expect('location', '/login');
    expect(await users.findById(account.id)).toMatchObject({
      passwordHash: 'reset again',
      mustChangePassword: true,
    });
    await browser.get('/login').expect(200, /<form/);
  });
});

describe('the app on the sign-in page', () => {
  const NAMED = /to continue to <strong>([^<]*)<\/strong>/;

  async function pendingFor(name: string): Promise<{ id: string; clientId: string }> {
    const app = await addApp(server, { name });
    const { headers } = await open().get(authorizeUrl(app)).expect(303);
    const id = String(headers.location).replace('/login?request=', '');
    return { id, clientId: app.clientId };
  }

  it('is named under the heading, also after a wrong password', async () => {
    const { id } = await pendingFor('Payroll');
    const page = await open().get(`/login?request=${id}`).expect(200);
    expect(NAMED.exec(page.text)?.[1]).toBe('Payroll');
    expect(page.text.indexOf('</h1>')).toBeLessThan(page.text.indexOf('to continue to'));
    const account = await addAccount(server);
    const refused = await login(open(), { ...account, password: 'not it' }, { request: id });
    expect(refused.status).toBe(401);
    expect(NAMED.exec(refused.text)?.[1]).toBe('Payroll');
  });

  it('is not named without a pending request, whatever the address says', async () => {
    for (const path of ['/login', '/login?appName=Payroll&app=Payroll']) {
      const { text } = await open().get(path).expect(200);
      expect(text).not.toContain('to continue to');
      expect(text).not.toContain('Payroll');
    }
    const account = await addAccount(server);
    const refused = await login(open(), { ...account, password: 'not it' });
    expect(refused.text).not.toContain('to continue to');
  });

  it('is escaped, and is the stored name and not one from the address', async () => {
    const { id } = await pendingFor('<b>"Evil" & co</b>');
    const { text } = await open().get(`/login?request=${id}&appName=Other`).expect(200);
    expect(text).not.toContain('<b>');
    expect(text).not.toContain('Other');
    expect(NAMED.exec(text)?.[1]).toBe('&lt;b&gt;&quot;Evil&quot; &amp; co&lt;/b&gt;');
  });
});
