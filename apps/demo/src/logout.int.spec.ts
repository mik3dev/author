import { Logger } from '@nestjs/common';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { type Account, addAccount, type Browser, openBrowser } from '../../server/test/browser.js';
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
    expect(cookieOf(res)).toBe(''); // a second click still has to find where to go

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
    expect(home).toContain('<p role="status">You are logged out.</p>'); // all that is sure here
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

  it('leaves author by the second click too when the first has its answer already', async () => {
    const { app, cookie } = await signedIn(server, demo);
    const first = await press('/logout', cookie);
    // The browser drops that answer when this one is on its way.
    const second = await press('/logout', cookie);
    expect(pathOf(second.headers.location as string)).toMatch(/^\/end-session\?/);
    expect(second.headers.location).toBe(first.headers.location);
    // For everything else nobody is signed in.
    const get = (path: string) => request(demo.address).get(path).set('cookie', cookie);
    const home = await get('/').expect(200);
    expect(home.text).toContain('Test a login');
    expect(home.text).not.toContain(app.clientId);
    await get('/call-api').expect(303).expect('location', '/');
    expect((await press('/refresh', cookie)).headers.location).toBe('/');
    expect((await press('/login', cookie)).status).toBe(400); // no credentials either
    expect((await press('/logout', cookie)).headers.location).toBe(first.headers.location);
    // "Start over" forgets the address as well.
    expect((await press('/start-over', cookie)).headers.location).toBe('/');
    expect((await press('/logout', cookie)).headers.location).toBe(`${server.url}/end-session`);
  });

  it('is over for every page while it waits for author', async () => {
    const { account, browser, author, cookie } = await signedIn(server, demo);
    const callback = await signInAt(author, account, await start(browser, {})); // in another tab
    const revoked = holdAnswer('/revoke');
    const logout = press('/logout', cookie);
    await revoked.served;
    const sessions = demo.app.get(Sessions);
    const { size } = sessions;
    const get = (path: string) => request(demo.address).get(path).set('cookie', cookie);
    expect((await get('/').expect(200)).text).not.toContain('Hello,');
    await get('/call-api').expect(303).expect('location', '/');
    const late = await get(pathOf(callback)).expect(400);
    expect(cookieOf(late)).toBe('');
    expect(sessions.size).toBe(size);
    revoked.release();
    expect(pathOf((await logout).headers.location as string)).toMatch(/^\/end-session\?/);
    expect((await get('/')).text).not.toContain('Hello,');
  });

  it('does not get in the way of the next login', async () => {
    const { account, app, author, browser, cookie } = await signedIn(server, demo);
    const first = await browser.post('/logout').expect(303);
    await author.get(pathOf(first.headers.location as string)).expect(303);
    const { size } = demo.app.get(Sessions);
    const next = pairOf((await logIn(browser, author, account, app)).res);
    expect(next).not.toBe(cookie);
    expect(demo.app.get(Sessions).size).toBe(size); // in the place of the one that logged out
    expect((await browser.get('/')).text).toContain('Hello,');
    const second = await browser.post('/logout').expect(303);
    expect(second.headers.location).not.toBe(first.headers.location); // its own ID token
    await author.get(pathOf(second.headers.location as string)).expect(303);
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

  it('has author ask when the demo has forgotten the login', async () => {
    const { account, app, author, browser, cookie } = await signedIn(server, demo);
    demo.app.get(Sessions).remove(cookie.split('=')[1]); // it expired, or the demo was restarted
    const res = await browser.post('/logout').expect(303);
    expect(res.headers.location).toBe(`${server.url}/end-session`);
    expect(cookieOf(res)).toContain('author-demo=;');
    const question = await author.get(pathOf(res.headers.location as string)).expect(200);
    expect(question.text).toContain(account.email);
    expect(question.text).toMatch(/<form method="post" action="\/logout">[^]*Sign out/);
    await author.post('/logout').expect(200, /You are signed out/);
    const next = await start(browser, { client_id: app.clientId, client_secret: app.secret });
    expect(await asksForPassword(author, next)).toBe(true);
  });

  it('ends at the page of author for whoever is signed in nowhere', async () => {
    const res = await openBrowser(demo).post('/logout').expect(303);
    expect(res.headers.location).toBe(`${server.url}/end-session`);
    await openBrowser(server)
      .get('/end-session')
      .expect(200, /You are signed out/);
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
    return { account, app, callback, cookie, done, release: token.release };
  }

  it.each<[string, string, string, (app: { clientId: string }) => Record<string, string>]>([
    ['"Start over"', '/start-over', '/', () => ({})],
    ['"Log out"', '/logout', '/end-session', () => ({})], // it signed in there long ago
    ['"Test login again"', '/login', '/authorize', () => ({})],
    ['another login', '/login', '/authorize', ({ clientId }) => ({ client_id: clientId })],
  ])('by %s creates no session, and gives its tokens back', async (name, path, to, fields) => {
    const { account, app, cookie, done, release } = await exchanging();
    const sessions = demo.app.get(Sessions);
    const winner = await press(path, cookie, fields(app));
    expect(winner.status).toBe(303);
    expect(new URL(winner.headers.location as string, demo.url).pathname).toBe(to);
    const [size, kept] = [sessions.size, sessions.get(cookie.split('=')[1])];
    release();
    const res = await done;
    expect([res.status, res.headers.location, cookieOf(res)]).toEqual([303, '/', '']);
    expect(sessions.size).toBe(size);
    expect(sessions.get(cookie.split('=')[1])).toBe(kept);
    // The login from before goes on until another one takes its place.
    const goesOn = name === '"Test login again"';
    await vi.waitFor(async () =>
      expect(await familiesOf(server, account)).toEqual({ all: 2, revoked: goesOn ? 1 : 2 }),
    );
    const { text } = await request(demo.address).get('/').set('cookie', cookie);
    expect(text.includes('Hello,')).toBe(goesOn);
  });

  it('uses its code once when the callback is opened twice', async () => {
    const { account, callback, cookie, done, release } = await exchanging();
    const twice = await request(demo.address).get(pathOf(callback)).set('cookie', cookie);
    expect(twice.status).toBe(400);
    release();
    expect((await press('/refresh', pairOf(await done))).headers.location).toBe('/');
    await vi.waitFor(async () =>
      expect(await familiesOf(server, account)).toEqual({ all: 2, revoked: 1 }),
    );
  });

  it('is not overtaken by a refresh of the login from before', async () => {
    const { account, cookie, done, release } = await exchanging();
    expect((await press('/refresh', cookie)).headers.location).toBe('/');
    release();
    const next = pairOf(await done);
    expect((await press('/refresh', next)).headers.location).toBe('/');
    expect(loginOf(demo, next)?.refreshedAt).toBeDefined();
    await vi.waitFor(async () =>
      expect(await familiesOf(server, account)).toEqual({ all: 2, revoked: 1 }),
    );
  });
});

describe('a login that the demo forgets', () => {
  const revoked = (account: Account, all: number, count: number) =>
    vi.waitFor(async () =>
      expect(await familiesOf(server, account)).toEqual({ all, revoked: count }),
    );

  it('gives its tokens back after "Start over", which does not wait for that', async () => {
    const { account, cookie } = await signedIn(server, demo);
    const answer = holdAnswer('/revoke');
    expect((await press('/start-over', cookie)).headers.location).toBe('/'); // still held
    await answer.served;
    answer.release();
    await revoked(account, 1, 1);
  });

  it('is forgotten all the same when author cannot be reached', async () => {
    const { cookie } = await signedIn(server, demo);
    const warn = vi.spyOn(Logger.prototype, 'warn');
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(
      new TypeError('fetch failed', { cause: { code: 'ECONNREFUSED' } }),
    );
    expect((await press('/start-over', cookie)).status).toBe(303);
    await vi.waitFor(() => expect(warn.mock.calls).toEqual([['Revocation failed: ECONNREFUSED']]));
    expect(loginOf(demo, cookie)).toBeUndefined();
  });

  it('gives its tokens back when the form starts another one', async () => {
    const { account, app, cookie } = await signedIn(server, demo);
    await press('/login', cookie, { client_id: app.clientId, client_secret: app.secret });
    await revoked(account, 1, 1);
  });

  it('gives its tokens back when "Test login again" has worked, and only those', async () => {
    const { account, author, browser } = await signedIn(server, demo);
    const callback = await signInAt(author, account, await start(browser, {}));
    expect(await familiesOf(server, account)).toEqual({ all: 1, revoked: 0 }); // may still fail
    await browser.get(pathOf(callback)).expect(303);
    await revoked(account, 2, 1);
    await browser.post('/refresh').expect(303);
    expect((await browser.get('/')).text).toContain('Refreshed at');
  });

  it('gives its tokens back when "Test login again" fails', async () => {
    const { account, browser } = await signedIn(server, demo);
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('fetch failed'));
    await browser.post('/login').type('form').send({}).expect(502);
    await revoked(account, 1, 1);
  });

  it('gives its tokens back when /userinfo does not say who signed in', async () => {
    const account = await addAccount(server);
    const send = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) =>
      String(input).endsWith('/userinfo') ? Response.json({}, { status: 500 }) : send(input, init),
    );
    const app = await registerDemo(server, demo);
    const { res } = await logIn(openBrowser(demo), openBrowser(server), account, app);
    expect(res.status).toBe(502);
    await revoked(account, 1, 1);
  });
});
