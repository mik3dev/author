import { Logger } from '@nestjs/common';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { addAccount, type Browser, openBrowser } from '../../server/test/browser.js';
import { startServer, type TestServer } from '../../server/test/harness.js';
import {
  cookieOf,
  type Demo,
  familiesOf,
  holdAnswer,
  logIn,
  loginOf,
  pairOf,
  pathOf,
  registerDemo,
  signedIn,
  signInAt,
  start,
  startDemo,
} from '../test/demo.js';
import { Sessions } from './sessions.js';

let server: TestServer;
let demo: Demo;
beforeAll(async () => {
  server = await startServer();
  demo = await startDemo(server);
});
afterAll(async () => {
  await demo.app.close();
  await server.close();
});
afterEach(() => vi.restoreAllMocks());

const press = (path: string, cookie: string, fields: Record<string, string> = {}) =>
  request(demo.address)
    .post(path)
    .set('origin', demo.url)
    .set('cookie', cookie)
    .type('form')
    .send(fields)
    .then(res => res);

/** Whether author wants a password for the next login of the demo. */
async function asksForPassword(author: Browser, authorizationUrl: string): Promise<boolean> {
  const authorize = await author.get(pathOf(authorizationUrl)).expect(303);
  const res = await author.get(authorize.headers.location as string);
  return res.status === 200 && res.text.includes('type="password"');
}

describe('"Log out"', () => {
  it('"Log out" revokes its refresh token, ends the author session and comes back', async () => {
    const { account, app, browser, author, cookie, held } = await signedIn(server, demo);
    expect((await browser.get('/')).text).toContain('action="/logout"');
    const { idToken } = held();
    const res = await browser.post('/logout').expect(303);
    // Before author has seen the browser: it might never get there.
    expect(await familiesOf(server, account)).toEqual({ all: 1, revoked: 1 });
    expect(loginOf(demo, cookie)).toBeUndefined();
    expect(cookieOf(res)).toContain('author-demo=;');

    const url = new URL(res.headers.location as string);
    expect(url.origin + url.pathname).toBe(`${server.url}/end-session`);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      id_token_hint: idToken,
      client_id: app.clientId,
      post_logout_redirect_uri: `${demo.url}/`,
      state: 'logged-out',
    });
    const back = await author.get(pathOf(url.href)).expect(303);
    expect(back.headers.location).toBe(`${demo.url}/?state=logged-out`);
    const home = (await browser.get(pathOf(back.headers.location as string)).expect(200)).text;
    expect(home).toContain('Test a login');
    expect(home).toContain('You are logged out');
    expect(home).not.toContain(app.clientId);
    expect((await browser.get('/')).text).not.toContain('You are logged out');

    const next = await start(browser, { client_id: app.clientId, client_secret: app.secret });
    expect(await asksForPassword(author, next)).toBe(true); // next login asks for the password
  });

  it('leaves author by both requests of a double click', async () => {
    const { author, cookie } = await signedIn(server, demo);
    const revoked = holdAnswer('/revoke');
    const first = press('/logout', cookie);
    await revoked.served;
    // The browser follows only this one.
    const second = await press('/logout', cookie);
    expect(pathOf(second.headers.location as string)).toMatch(/^\/end-session\?/);
    revoked.release();
    expect((await first).headers.location).toBe(second.headers.location);
    await author.get(pathOf(second.headers.location as string)).expect(303);
    expect(loginOf(demo, cookie)).toBeUndefined();
  });

  it('goes on when the revocation fails, and logs no token', async () => {
    const lines: unknown[] = [];
    for (const level of ['log', 'warn', 'error', 'debug', 'verbose'] as const) {
      vi.spyOn(Logger.prototype, level).mockImplementation((...args) => void lines.push(args));
    }
    const { browser, cookie, held } = await signedIn(server, demo);
    await browser.post('/refresh').expect(303);
    const { accessToken, refreshToken, idToken } = held();
    const send = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) =>
      String(input).endsWith('/revoke')
        ? Promise.reject(new TypeError('fetch failed', { cause: { code: 'ECONNRESET' } }))
        : send(input, init),
    );
    const res = await browser.post('/logout').expect(303);
    expect(pathOf(res.headers.location as string)).toMatch(/^\/end-session\?/);
    expect(loginOf(demo, cookie)).toBeUndefined();
    expect(cookieOf(res)).toContain('author-demo=;');
    const logged = JSON.stringify(lines);
    expect(logged).toContain('Revocation failed: ECONNRESET');
    for (const secret of [accessToken, refreshToken, idToken, cookie.split('=')[1]]) {
      expect(logged).not.toContain(secret);
    }
  });

  it('works without a refresh token', async () => {
    const { app, author, browser } = await signedIn(server, demo, { refreshEnabled: false });
    const res = await browser.post('/logout').expect(303);
    await author.get(pathOf(res.headers.location as string)).expect(303);
    const next = await start(browser, { client_id: app.clientId, client_secret: app.secret });
    expect(await asksForPassword(author, next)).toBe(true);
  });

  it('ends at the page of author when the post-logout URI is not registered', async () => {
    const { author, browser, cookie } = await signedIn(server, demo, {
      postLogoutRedirectUris: [],
    });
    const res = await browser.post('/logout').expect(303);
    const page = await author.get(pathOf(res.headers.location as string)).expect(400);
    expect(page.text).toContain('This app cannot sign you out');
    expect(loginOf(demo, cookie)).toBeUndefined();
  });

  it('leads to the start page without a login', async () => {
    await openBrowser(demo).post('/logout').expect(303).expect('location', '/');
  });
});

describe('a login that is overtaken', () => {
  /** Signs in as far as the callback, whose exchange author has answered and the demo not yet read. */
  async function exchanging() {
    const account = await addAccount(server);
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await registerDemo(server, demo);
    // Signed in already, so that the page has all its buttons in another tab.
    const cookie = pairOf((await logIn(browser, author, account, app)).res);
    const callback = await signInAt(author, account, await start(browser, {}));
    const token = holdAnswer('/token');
    const done = request(demo.address)
      .get(pathOf(callback))
      .set('cookie', cookie)
      .then(res => res);
    await token.served;
    return { account, app, cookie, done, release: token.release };
  }

  it.each<[string, string, (app: { clientId: string }) => Record<string, string>]>([
    ['"Start over"', '/start-over', () => ({})],
    ['"Log out"', '/logout', () => ({})],
    ['"Test login again"', '/login', () => ({})],
    ['another login', '/login', ({ clientId }) => ({ client_id: clientId })],
  ])('by %s creates no session, and gives its tokens back', async (_, path, fields) => {
    const { account, app, cookie, done, release } = await exchanging();
    const sessions = demo.app.get(Sessions);
    const winner = await press(path, cookie, fields(app));
    expect(winner.status).toBe(303);
    const [size, kept] = [sessions.size, sessions.get(cookie.split('=')[1])];
    release();
    const res = await done;
    expect([res.status, res.headers.location, cookieOf(res)]).toEqual([303, '/', '']);
    expect(sessions.size).toBe(size);
    expect(sessions.get(cookie.split('=')[1])).toBe(kept);
    // The first login's own family is left, unless something ended it.
    expect((await familiesOf(server, account)).revoked).toBeGreaterThanOrEqual(1);
    const { text } = await request(demo.address).get('/').set('cookie', cookie);
    expect(text).not.toContain('Hello,');
  });
});
