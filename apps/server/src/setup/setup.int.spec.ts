import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { Logger } from '@nestjs/common';
import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { startServer, type TestServer } from '../../test/harness.js';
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
    const log = vi.spyOn(Logger.prototype, 'log'); // after start: the harness spies on it too
    expect(code).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const page = await get('/setup').expect(200);
    expect(page.text).toContain('name="code"');
    expect(page.text).not.toContain(code);

    await post('/setup', { ...form, code: 'wrong' }).expect(400);
    await post('/setup', { ...form, code })
      .expect(303)
      .expect('location', '/login');
    await get('/setup').expect(404);
    await post('/setup', { ...form, code }).expect(404);

    expect(await userRows()).toMatchObject([
      { email: 'ada@example.com', name: 'Ada', is_admin: true, must_change_password: false },
    ]);
    const events = log.mock.calls.map(([message]) => String(message));
    const [{ id }] = await userRows();
    expect(events).toContain(JSON.stringify({ userId: id, event: 'setup.completed' }));
    expect(events.join()).not.toMatch(/ada@example\.com|correct horse/);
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
    expect(results.map(res => res.status).sort()).toEqual([303, 404]);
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
