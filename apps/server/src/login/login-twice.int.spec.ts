import { PasswordService } from '@mik3dev/nestjs-auth/password';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { addAccount } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { setPassword } from '../../test/passwords.js';
import { firstTokens, newScene, refresh } from '../../test/token-client.js';
import { sha256Hex } from '../opaque.js';

const PASSWORD = 'correct horse battery';

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
  await addAccount(server, { isAdmin: true }); // without one, /login sends a visitor to /setup
});
afterAll(() => server.close());

let clients = 0;
/** What a browser sends with that cookie, from an address of its own: the limits are per address. */
const asBrowser = (cookie: string) => ({
  accept: 'text/html',
  origin: server.url,
  cookie: `author=${cookie}`,
  'x-forwarded-for': `10.3.0.${++clients}`,
});
const cookieOf = (res: { headers: Record<string, unknown> }): string =>
  /^author=([^;]*)/.exec((res.headers['set-cookie'] as string[])[0]!)![1]!;

/** An app got tokens under a session, and the browser still has its cookie. */
async function yesterday() {
  const scene = await newScene(server);
  const { refresh_token } = await firstTokens(server, scene);
  const { userId, sid } = scene.grant;
  const hash = await server.app.get(PasswordService).hash(PASSWORD);
  await setPassword(server.pool, userId, hash, false);
  const { rows } = await server.pool.query('SELECT email FROM users WHERE id = $1', [userId]);
  const post = () =>
    request(server.address)
      .post('/login')
      .set(asBrowser(scene.cookieValue))
      .type('form')
      .send({ email: rows[0].email, password: PASSWORD })
      .expect(303);
  const refreshed = (status: number) => refresh(server, scene, refresh_token).expect(status);
  return { userId, sid, cookie: scene.cookieValue, post, refreshed };
}

const logout = (cookie: string) =>
  request(server.address)
    .post('/logout')
    .set(asBrowser(cookie))
    .expect(200, /You are signed out/);
const sidOf = async (cookie: string): Promise<string> =>
  (
    await server.pool.query('SELECT sid FROM sso_sessions WHERE cookie_hash = $1', [
      sha256Hex(cookie),
    ])
  ).rows[0]?.sid;

describe('a double click on "Sign in"', () => {
  it.each([
    ['a session that expired', 'the one that goes on', true, true],
    ['a session that expired', 'the new one', true, false],
    ['a live session', 'the one that goes on', false, true],
    ['a live session', 'the new one', false, false],
  ])('with %s: a logout with %s reaches the apps', async (_, __, expired, goesOn) => {
    const { sid, post, refreshed } = await yesterday();
    if (expired) {
      await server.pool.query('UPDATE sso_sessions SET expires_at = 1 WHERE sid = $1', [sid]);
    }
    const cookies = (await Promise.all([post(), post()])).map(cookieOf);
    const sids = await Promise.all(cookies.map(sidOf));
    expect(sids.filter(one => one === sid)).toHaveLength(1);
    await logout(cookies[sids.findIndex(one => (one === sid) === goesOn)]!);
    await refreshed(400);
  });
});

describe('a second tab, with the cookie that a login just replaced', () => {
  it('signs out of the apps too', async () => {
    const { cookie, post, refreshed } = await yesterday();
    await post();
    await logout(cookie);
    await refreshed(400);
  });

  it('is asked first without a hint, and the browser keeps its new cookie', async () => {
    const { cookie, post, refreshed } = await yesterday();
    await post();
    const res = await request(server.address).get('/end-session').set(asBrowser(cookie));
    expect(res.status).toBe(200);
    expect(res.text).toContain('<form method="post" action="/logout">');
    expect(res.headers).not.toHaveProperty('set-cookie');
    await refreshed(200);
  });

  it('is not signed in', async () => {
    const { cookie, post } = await yesterday();
    await post();
    await request(server.address)
      .get('/login')
      .set(asBrowser(cookie))
      .expect(200, /<form method="post" action="\/login">/);
  });
});
