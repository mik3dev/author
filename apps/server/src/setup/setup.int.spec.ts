import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { Logger } from '@nestjs/common';
import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { addApp, authorizeUrl } from '../../test/apps.js';
import { eventsIn, refuseEvents } from '../../test/audit.js';
import { addAccount, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureLogs } from '../../test/logs.js';
import { expectPageLimit } from '../../test/page-limit.js';
import { MIN_PASSWORD_LENGTH } from '../users/passwords.js';
import { UsersRepository } from '../users/users.repository.js';
import { SetupService } from './setup.service.js';

const form = { name: 'Ada', email: 'ada@example.com', password: 'correct horse battery' };

let server: TestServer;
const open = async () => (server = await startServer());
afterEach(async () => {
  vi.restoreAllMocks();
  await server.close();
});

const get = (path: string) => request(server.address).get(path).set('accept', 'text/html');
let client = 0;
// A new address per post: the rate limit is per IP.
const post = (path: string, body: object, ip = `10.0.0.${++client}`) =>
  request(server.address)
    .post(path)
    .set('accept', 'text/html')
    .set('origin', server.url)
    .set('x-forwarded-for', ip)
    .type('form')
    .send(body);
const userRows = async () => (await server.pool.query('SELECT * FROM users')).rows;

describe('/setup', () => {
  it('needs the code, creates the admin, then disappears', async () => {
    const { setupCode: code } = await open();
    const log = captureLogs(); // after start: the harness spies on it too
    expect(code).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const page = await get('/setup').expect(200);
    expect(page.text).toContain('name="code"');
    expect(page.text).not.toContain(code);

    await post('/setup', { ...form, code: 'wrong' }).expect(400);
    const ip = '10.9.8.7';
    await post('/setup', { ...form, code }, ip)
      .expect(303)
      .expect('location', '/login?notice=admin-created');
    await get('/setup').expect(404);
    // The form sent twice: the browser shows this answer, and not the one that did it.
    for (const again of [code, 'wrong']) {
      await post('/setup', { ...form, code: again })
        .expect(303)
        .expect('location', '/login');
    }

    expect(await userRows()).toMatchObject([
      { email: 'ada@example.com', name: 'Ada', is_admin: true, must_change_password: false },
    ]);
    const [{ id: userId }] = await userRows();
    const events = await eventsIn(server.pool);
    expect(events).toMatchObject([
      { action: 'setup.completed', outcome: 'ok', actor_id: null, user_id: userId, ip },
    ]);
    const { at, id: auditId } = events[0]!;
    expect(log.raw()).toEqual([
      { event: 'setup.completed', userId, at: at.toISOString(), ip, auditId },
    ]);
    for (const kept of [JSON.stringify(events), log.lines().join()]) {
      expect(kept).not.toMatch(/ada@example\.com|correct horse/);
      expect(kept).not.toContain(code);
    }
  });

  it('creates nobody when the event cannot be written, and the same code is still good', async () => {
    await open();
    const log = captureLogs();
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const accept = await refuseEvents(server.pool, 'setup.completed');
    await post('/setup', { ...form, code: server.setupCode }).expect(500);
    expect(await userRows()).toEqual([]);
    expect(await eventsIn(server.pool)).toEqual([]);
    expect(log.lines()).toEqual([]);
    expect(error).toHaveBeenCalledOnce();
    await accept();
    await post('/setup', { ...form, code: server.setupCode }).expect(303);
    expect(await userRows()).toHaveLength(1);
  });

  it('prints where to take the code, right before it', async () => {
    await open();
    const log = vi.spyOn(Logger.prototype, 'log');
    await server.app.get(SetupService).onApplicationBootstrap();
    expect(log.mock.calls.map(([message]) => String(message))).toEqual([
      `No administrator yet. Open ${server.url}/setup and enter this code.`,
      expect.stringMatching(/^Setup code: [A-Za-z0-9_-]{43}$/),
    ]);
  });

  it('prints no code once an admin exists', async () => {
    await open();
    await post('/setup', { ...form, code: server.setupCode }).expect(303);
    const log = vi.spyOn(Logger.prototype, 'log');
    await server.app.get(SetupService).onApplicationBootstrap();
    expect(log).not.toHaveBeenCalled();
  });

  it('creates one admin when submitted twice at once', async () => {
    await open();
    const code = server.setupCode;
    const submit = (email: string) => post('/setup', { ...form, email, code });
    const results = await Promise.all([submit('a@example.com'), submit('b@example.com')]);
    expect(results.map(res => res.status)).toEqual([303, 303]);
    expect(results.map(res => res.headers.location).sort()).toEqual([
      '/login',
      '/login?notice=admin-created',
    ]);
    expect(await userRows()).toHaveLength(1);
  });

  it.each([
    ['  spaced ünïcode pass  ', 303],
    ['x'.repeat(1100), 400],
    ['short', 400],
    ['', 400],
  ])('password %s: %i', async (password, status) => {
    await open();
    const res = await post('/setup', { ...form, password, code: server.setupCode });
    expect(res.status).toBe(status);
    if (status !== 303) {
      expect(res.text).toContain('id="password-error"');
      expect(await userRows()).toEqual([]);
      return;
    }
    // Kept exactly as typed: not trimmed.
    const user = await server.app.get(UsersRepository).findByEmail(form.email);
    const passwords = server.app.get(PasswordService);
    expect(await passwords.verify(user!.passwordHash, password)).toBe(true);
    expect(await passwords.verify(user!.passwordHash, password.trim())).toBe(false);
  });

  it('says how long the password must be', async () => {
    await open();
    const page = await get('/setup').expect(200);
    expect(page.text).toContain(`${MIN_PASSWORD_LENGTH} to 64 characters.`);
  });

  it('refuses a password of 14 characters and accepts one of 15', async () => {
    await open();
    const submit = (password: string) =>
      post('/setup', { ...form, password, code: server.setupCode });
    const short = await submit('fourteen chars').expect(400);
    expect(short.text).toContain('at least 15 characters');
    expect(await userRows()).toEqual([]);
    await submit('fifteen letters').expect(303);
  });

  it('keeps the name and the email on an error, never the password or the code', async () => {
    await open();
    const res = await post('/setup', {
      name: 'Grace',
      email: 'not-an-email',
      password: 'do-not-show-me',
      code: server.setupCode,
    }).expect(400);
    expect(res.text).toContain('value="Grace"');
    expect(res.text).toContain('value="not-an-email"');
    expect(res.text).toMatch(/aria-invalid="true"\s+aria-describedby="email-error"/);
    expect(res.text).not.toContain('do-not-show-me');
    expect(res.text).not.toContain(server.setupCode);
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('checks the code before the fields', async () => {
    await open();
    const res = await post('/setup', { code: 'wrong' }).expect(400);
    expect(res.text).toContain('id="code-error"');
    expect(res.text).not.toContain('id="email-error"');
  });

  // The way back when the only administrator is locked out: demoted in the database, still a user.
  it('says that an email is taken, and takes another one with the same code', async () => {
    await open();
    const old = await addAccount(server);
    const before = await userRows();
    const typed = { ...form, name: 'Grace', email: ` ${old.email.toUpperCase()} ` };

    // Only to who has the code.
    const stranger = await post('/setup', { ...typed, code: 'wrong' }).expect(400);
    expect(stranger.text).toContain('id="code-error"');
    expect(stranger.text).not.toContain('id="email-error"');

    const code = server.setupCode;
    const res = await post('/setup', { ...typed, code }).expect(400);
    expect(res.text).toMatch(/id="email-error"[^>]*>Another user has this email/);
    expect(res.text).toMatch(/aria-invalid="true"\s+aria-describedby="email-error"/);
    expect(res.text).not.toContain('id="code-error"');
    expect(res.text).toContain('value="Grace"');
    expect(res.text).toContain(`value="${typed.email}"`);
    expect(res.text).not.toContain(form.password);
    expect(res.text).not.toContain(code);
    expect(await userRows()).toEqual(before);

    await post('/setup', { ...form, code }).expect(303);
    const rows = await userRows();
    expect(rows).toHaveLength(2);
    expect(rows).toContainEqual(before[0]);
    expect(rows).toContainEqual(expect.objectContaining({ email: form.email, is_admin: true }));
  });

  it('counts a repeated field as missing', async () => {
    await open();
    const res = await post('/setup', {
      ...form,
      name: ['Ada', 'Eve'],
      code: server.setupCode,
    }).expect(400);
    expect(res.text).toContain('id="name-error"');
  });

  it('puts user input in pages escaped', async () => {
    await open();
    const res = await post('/setup', {
      ...form,
      name: '<script>',
      email: '"><img>',
      code: 'wrong',
    }).expect(400);
    expect(res.text).toContain('value="&lt;script&gt;"');
    expect(res.text).not.toContain('<script>');
    expect(res.text).not.toContain('"><img>');
  });

  it('refuses a cross-site post with the error page', async () => {
    await open();
    const res = await post('/setup', { ...form, code: server.setupCode })
      .set('origin', 'https://evil.example')
      .expect(403)
      .expect('content-type', /text\/html/);
    expect(res.text).toContain('Request refused');
    expect(await userRows()).toEqual([]);
  });

  it('answers one address 600 times per minute, and what other sites cause apart', async () => {
    await open();
    await expectPageLimit(server, '10.9.9.8', [['get', '/setup']]);
    await post('/setup', { code: 'wrong' }, '10.9.9.8').expect(400); // with a limit of its own
  });

  it('allows 5 posts per minute per address', async () => {
    await open();
    const attempt = () => post('/setup', { code: 'wrong' }, '10.9.9.9');
    for (let i = 0; i < 5; i++) await attempt().expect(400);
    const res = await attempt().expect(429);
    expect(res.text).toContain('Too many requests');
    expect(res.headers['retry-after']).toBeUndefined();
    expect(res.headers['x-ratelimit-remaining']).toBeUndefined();
    await post('/setup', { code: 'wrong' }).expect(400); // another address
  });
});

describe('/login on a new server', () => {
  const NOTICE = 'role="status">Administrator created. Sign in to continue.<';
  const createAdmin = () => post('/setup', { ...form, code: server.setupCode }).expect(303);

  it('sends a visitor to /setup while there is no admin', async () => {
    await open();
    await get('/login').expect(303).expect('location', '/setup');
    await get('/login?notice=admin-created').expect(303).expect('location', '/setup');
  });

  it('stays for who comes from an app, or is signed in already', async () => {
    await open();
    const browser = openBrowser(server);
    const { headers } = await browser.get(authorizeUrl(await addApp(server))).expect(303);
    await browser.get(String(headers.location)).expect(200, /<form method="post"/);
    await login(browser, await addAccount(server)).expect(303);
    await browser.get('/login').expect(200, /You are signed in/);
  });

  it('says that the administrator was created', async () => {
    await open();
    const { headers } = await createAdmin();
    const page = await get(String(headers.location)).expect(200);
    expect(page.text).toContain(NOTICE);
    expect(page.text).toContain('<form method="post" action="/login">');
    // A failed sign-in does not say it again: the form posts to the address without it.
    const failed = await post('/login', { email: form.email, password: 'wrong' }).expect(401);
    expect(failed.text).not.toContain('role="status"');
  });

  it.each([
    '',
    '?notice=zzz-marker',
    '?notice=constructor',
    '?notice=admin-created&notice=admin-created',
  ])('shows no notice for "%s"', async query => {
    await open();
    await createAdmin();
    const page = await get(`/login${query}`).expect(200);
    expect(page.text).toContain('<form');
    expect(page.text).not.toMatch(/role="status"|zzz-marker|native code/);
  });
});
