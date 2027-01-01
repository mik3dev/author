import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import type request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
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
import { UsersRepository } from '../users/users.repository.js';

const UNKNOWN = '00000000-0000-4000-8000-000000000000';
const TEMPORARY = /id="temporary-password">([a-z-]+)</;
const ACTIONS = ['disable', 'enable', 'reset-password', 'end-sessions', 'admin', 'auditor'];

let server: TestServer;
let users: UsersRepository;
let ada: Account;
let admin: Browser;
beforeAll(async () => {
  server = await startServer();
  users = server.app.get(UsersRepository);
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
const newEmail = () => `${randomUUID()}@example.com`;
const passwordIn = (html: string): string =>
  TEMPORARY.exec(html)?.[1] ?? expect.unreachable('no temporary password');
/** As htmx asks. */
const htmx = <T extends request.Test>(test: T): T =>
  test.set('hx-request', 'true').set('accept', '*/*') as T;

describe('access to the users pages', () => {
  it('is closed to anonymous and to non-admin users', async () => {
    const anonymous = openBrowser(server);
    await anonymous.get('/console/users').expect(303).expect('location', '/login');
    await post('/console/users', { name: 'X', email: newEmail() }, anonymous).expect(401);

    const account = await addAccount(server);
    const browser = openBrowser(server);
    await login(browser, account).expect(303);
    await browser.get('/console/users').expect(403);
    for (const action of ACTIONS) {
      await post(`/console/users/${account.id}/${action}`, { admin: 'grant' }, browser).expect(403);
    }
    expect((await users.findById(account.id))?.isAdmin).toBe(false);
  });
});

describe('the list of users', () => {
  it('lists them with their email, and says in words who is admin or disabled', async () => {
    const other = await addAccount(server);
    await users.setDisabled(other.id, true);
    const { text } = await admin.get('/console/users').expect(200);
    expect(text).toContain(`href="/console/users/${ada.id}"`);
    expect(text).toContain(`href="/console/users/${other.id}"`);
    expect(text).toContain(other.email);
    expect(text).toContain('href="/console/users/new"');
    expect(text).toContain('Administrator');
    expect(text.match(/>Disabled</g)).toHaveLength(1);
    expect(text).not.toContain('argon2');
  });

  it('marks in the navigation the page one is on', async () => {
    const current = /<a href="([^"]+)" aria-current="page">/g;
    const hrefs = async (path: string) =>
      [...(await admin.get(path).expect(200)).text.matchAll(current)].map(([, href]) => href);
    expect(await hrefs('/console/users')).toEqual(['/console/users']);
    expect(await hrefs('/console/users/new')).toEqual(['/console/users']);
    expect(await hrefs(`/console/users/${ada.id}`)).toEqual(['/console/users']);
    expect(await hrefs('/console/apps')).toEqual(['/console/apps']);
    expect(await hrefs('/console/keys')).toEqual(['/console/keys']);
  });
});

describe('creating a user', () => {
  it('has a form without a password field', async () => {
    const { text } = await admin.get('/console/users/new').expect(200);
    expect(text).toContain('method="post" action="/console/users"');
    expect(text).toContain('name="name"');
    expect(text).toContain('name="email"');
    expect(text).not.toContain('type="password"');
  });

  it('creates a user with a temporary password shown once, to be changed at first login', async () => {
    const log = captureLogs();
    const email = newEmail();
    const res = await post('/console/users', { name: ' Grace ', email }).expect(201);
    const password = passwordIn(res.text);
    const user = await users.findByEmail(email);
    expect(user).toMatchObject({ name: 'Grace', isAdmin: false, mustChangePassword: true });
    expect(res.headers['hx-push-url']).toBe(`/console/users/${user!.id}`);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.text.split(password)).toHaveLength(2);
    expect(res.text).toContain('will not be shown again');
    for (const path of ['/console/users', `/console/users/${user!.id}`]) {
      expect((await admin.get(path).expect(200)).text).not.toContain(password);
    }
    expect(log.events()).toEqual([
      { event: 'admin.action', action: 'user.create', userId: user!.id, adminId: ada.id },
    ]);
    for (const secret of [password, email, 'Grace']) {
      expect(log.lines().join()).not.toContain(secret);
    }

    const browser = openBrowser(server);
    await login(browser, { email, password }).expect(303).expect('location', '/login/password');
    await changePassword(browser, 'a password of my own').expect(303).expect('location', '/login');
    expect((await users.findById(user!.id))?.mustChangePassword).toBe(false);
  });

  it('generates passwords that the server itself accepts, the longest and the shortest', async () => {
    const passwords = server.app.get(PasswordService);
    const email = newEmail();
    const first = passwordIn((await post('/console/users', { name: 'A', email })).text);
    expect(first.split('-').length).toBeGreaterThanOrEqual(6);
    expect((await passwords.check(first)).problems).toEqual([]);
    // The longest: six times the longest word of the library's list, with the separators.
    const main = createRequire(import.meta.url).resolve('@mik3dev/auth-password');
    const source = readFileSync(join(dirname(main), 'index.mjs'), 'utf8');
    const list = /EFF_LARGE_WORDLIST = Object\.freeze\(`([^`]+)`/.exec(source)![1]!.trim();
    const lengths = list.split(/\s+/).map(word => word.length);
    expect(lengths).toHaveLength(7776);
    // Six words of the longest length, and six of the shortest: both limits of the policy.
    for (const length of [Math.max(...lengths), Math.min(...lengths)]) {
      const extreme = Array(6).fill('a'.repeat(length)).join('-');
      expect((await passwords.check(extreme)).problems).toEqual([]);
    }
  });

  it('says when the email is already used', async () => {
    const existing = await addAccount(server);
    const before = (await users.list()).length;
    const log = captureLogs();
    const email = ` ${existing.email.toUpperCase()} `;
    const res = await post('/console/users', { name: 'Typed "name"', email }).expect(409);
    expect(res.text).toContain('value="Typed &quot;name&quot;"');
    expect(res.text).toContain(`value="${email}"`);
    expect(res.text).toMatch(/name="email"[^>]*aria-invalid="true"/);
    expect(res.text).toMatch(/id="email-error"[^>]*>Another user has this email/);
    expect(res.text).not.toMatch(TEMPORARY);
    expect(res.text).not.toContain('was not created');
    expect(res.text).toContain('The user may already be in the list.');
    expect(res.headers['hx-push-url']).toBe('/console/users/new');
    expect(await users.list()).toHaveLength(before);
    expect(log.events()).toEqual([]);
  });

  it('keeps what was typed and marks the wrong fields', async () => {
    const res = await post('/console/users', { name: '', email: 'not <an> email' }).expect(400);
    expect(res.text).toContain('value="not &lt;an&gt; email"');
    expect(res.text).toContain('id="name-error"');
    expect(res.text).toContain('id="email-error"');
    expect(res.text).toContain('The user was not created.');
    expect(res.text).toMatch(/role="alert"[^>]*autofocus/);
    expect(res.text).toContain('href="#email"');
    await post('/console/users').expect(400);
  });
});

describe('the detail page', () => {
  it('shows who the user is', async () => {
    const account = await addAccount(server, { mustChangePassword: true });
    const { text } = await admin.get(`/console/users/${account.id}`).expect(200);
    expect(text).toContain(account.email);
    expect(text).toContain('Ada');
    expect(text).toMatch(/<dt>Administrator<\/dt>\s*<dd>No<\/dd>/);
    expect(text).toMatch(/<dt>Status<\/dt>\s*<dd>Enabled<\/dd>/);
    expect(text).toMatch(/<dt>Password<\/dt>\s*<dd>Temporary/);
    expect(text).toContain(`<time datetime="${account.createdAt.toISOString()}">`);
    expect(text).not.toContain('argon2');
    expect(text).not.toContain('This is your account');
    const own = (await admin.get(`/console/users/${ada.id}`)).text;
    expect(own).toContain('This is your account');
    expect(own).toMatch(/<dt>Administrator<\/dt>\s*<dd>Yes<\/dd>/);
  });

  it('says until when a temporary password is good, or that it has expired', async () => {
    const account = await addAccount(server, { mustChangePassword: true });
    const passwordOf = async (id: string) =>
      /<dt>Password<\/dt>\s*<dd>(.*)<\/dd>/.exec(
        (await admin.get(`/console/users/${id}`).expect(200)).text,
      )![1];
    const until = async (sql: string) =>
      server.pool.query(`UPDATE users SET temporary_until = ${sql} WHERE id = $1`, [account.id]);
    const soon = Date.now() + 60_000;
    await until(String(soon));
    expect(await passwordOf(account.id)).toMatch(
      `Temporary, good until <time datetime="${new Date(soon).toISOString()}">`,
    );
    await until('1');
    expect(await passwordOf(account.id)).toMatch(/^Temporary, and it has expired/);
    await until('NULL');
    expect(await passwordOf(account.id)).toMatch(/^Temporary: a new one/);
    expect(await passwordOf(ada.id)).toBe('Chosen by the user');
  });

  it.each([UNKNOWN, 'nope', '%00'])('answers 404 for the id %s', async id => {
    await admin.get(`/console/users/${id}`).expect(404, /User not found/);
    for (const action of ACTIONS) {
      await post(`/console/users/${id}/${action}`, { admin: 'grant', confirm: 'yes' }).expect(404);
    }
  });

  it('sends a reload of a posted address to the user, and changes nothing', async () => {
    const account = await addAccount(server);
    const before = await users.findById(account.id);
    for (const action of ACTIONS) {
      await admin
        .get(`/console/users/${account.id}/${action}`)
        .expect(303)
        .expect('location', `/console/users/${account.id}`);
      await admin.get(`/console/users/${UNKNOWN}/${action}`).expect(404);
    }
    expect(await users.findById(account.id)).toEqual(before);
  });

  it.each(['', '?notice=zzz', '?notice=constructor'])('shows no notice for "%s"', async query => {
    const { text } = await admin.get(`/console/users/${ada.id}${query}`).expect(200);
    expect(text).not.toMatch(/role="status"|zzz|function/);
  });
});

describe('the pages', () => {
  it('has no inline script or style, and moves the focus when htmx swaps them in', async () => {
    const account = await addAccount(server);
    const pages = [
      (await admin.get('/console/users')).text,
      (await admin.get('/console/users/new')).text,
      (await admin.get(`/console/users/${account.id}`)).text,
      (await post('/console/users', {})).text,
      (await post('/console/users', { name: 'A', email: newEmail() })).text,
      (await post(`/console/users/${account.id}/reset-password`)).text,
    ];
    for (const page of pages) {
      expect(page).not.toMatch(/<style|\sstyle=|<script(?![^>]*\ssrc=)|\son[a-z]+=/i);
      expect(page).not.toMatch(/(src|href)="(https?:)?\/\//);
    }
    const swapped = await htmx(admin.get('/console/users')).expect(200);
    expect(swapped.text).toMatch(/<h1 tabindex="-1" autofocus>/);
    const missing = await htmx(post(`/console/users/${UNKNOWN}/disable`)).expect(404);
    expect(missing.headers['hx-push-url']).toBe('false');
  });
});
