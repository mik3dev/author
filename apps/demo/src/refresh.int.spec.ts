import { Logger } from '@nestjs/common';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { openBrowser } from '../../server/test/browser.js';
import { startServer, type TestServer } from '../../server/test/harness.js';
import {
  cookieOf,
  type Demo,
  familiesOf,
  holdAnswer,
  loginOf,
  pathOf,
  signedIn,
  signInAt,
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

/** A button of the page, as a browser that holds `cookie` posts it. Sent at once. */
const press = (path: string, cookie: string) =>
  request(demo.address)
    .post(path)
    .set('origin', demo.url)
    .set('cookie', cookie)
    .then(res => res);

/** The second click arrives while the answer of author to the first is still on its way. */
async function doubleClick(cookie: string) {
  const token = holdAnswer('/token');
  const first = press('/refresh', cookie);
  await token.served;
  const arrived = vi.spyOn(demo.app.get(Sessions), 'get');
  const second = press('/refresh', cookie);
  await vi.waitFor(() => expect(arrived).toHaveBeenCalled());
  token.release();
  return { answers: await Promise.all([first, second]), calls: token.calls() };
}

describe('"Refresh token"', () => {
  it('"Refresh token" shows a new access token', async () => {
    const { account, browser, held } = await signedIn(server, demo);
    const jti = async () =>
      /&quot;jti&quot;: &quot;([^&]+)&quot;/.exec((await browser.get('/')).text)?.[1];
    const [before, first] = [held(), await jti()];
    expect((await browser.get('/')).text).not.toContain('Refreshed at');
    await browser.post('/refresh').expect(303).expect('location', '/');
    const after = held();
    expect(await jti()).not.toBe(first);
    expect(after.accessToken).not.toBe(before.accessToken);
    expect(after.refreshToken).not.toBe(before.refreshToken);
    expect(after.idToken).toBe(before.idToken); // author sends none with a refresh
    const { text } = await browser.get('/').expect(200);
    expect(text).toMatch(/Refreshed at \d\d:\d\d:\d\d UTC/);
    expect(text).toContain(`Hello, ${account.name}`);
    for (const { accessToken, refreshToken, idToken } of [before, after]) {
      for (const token of [accessToken, refreshToken, idToken]) {
        expect(text).not.toContain(token);
      }
    }
    await browser.post('/refresh').expect(303);
    expect(held().refreshToken).not.toBe(after.refreshToken);
  });

  it('sends one of two at once, and both clicks get its result', async () => {
    const { account, cookie, browser, held } = await signedIn(server, demo);
    const { answers, calls } = await doubleClick(cookie);
    expect(calls).toBe(1);
    for (const { status, headers } of answers) {
      expect([status, headers.location]).toEqual([303, '/']);
    }
    // Neither was a replay, so the session goes on.
    expect(await familiesOf(server, account)).toEqual({ all: 1, revoked: 0 });
    const { refreshToken } = held();
    await browser.post('/refresh').expect(303);
    expect(held().refreshToken).not.toBe(refreshToken);
  });

  it('is not there without a refresh token, and the page says why', async () => {
    const without = await signedIn(server, demo, { refreshEnabled: false });
    const { text } = await without.browser.get('/').expect(200);
    expect(text).not.toContain('action="/refresh"');
    expect(text).toContain('author gave no refresh token');
    const asked = vi.spyOn(globalThis, 'fetch');
    await without.browser.post('/refresh').expect(303).expect('location', '/'); // from an old page
    expect(asked).not.toHaveBeenCalled();
    const usual = (await (await signedIn(server, demo)).browser.get('/')).text;
    expect(usual).toContain('action="/refresh"');
    expect(usual).not.toContain('author gave no refresh token');
  });

  it('leads to the start page without a login', async () => {
    await openBrowser(demo).post('/refresh').expect(303).expect('location', '/?forgotten');
  });

  it('drops the tokens when the session has ended in author, and keeps the credentials', async () => {
    const { app, browser, author, cookie } = await signedIn(server, demo);
    await author.post('/logout').expect(200);
    const warn = vi.spyOn(Logger.prototype, 'warn');
    for (const { status, text } of (await doubleClick(cookie)).answers) {
      expect(status).toBe(400);
      expect(text).toContain('Your session ended in author');
      expect(text).toContain('invalid_grant');
      expect(text).toMatch(/<form method="post" action="\/login">[^]*Test login again/);
    }
    expect(warn.mock.calls).toEqual([['Refresh failed: invalid_grant']]);
    expect(loginOf(demo, cookie)).toBeUndefined();
    const home = (await browser.get('/')).text;
    expect(home).not.toContain('Hello,');
    expect(home).toContain(`value="${app.clientId}"`);
    vi.restoreAllMocks();
    const again = await browser.post('/login').type('form').send({}).expect(303);
    expect(new URL(again.headers.location as string).searchParams.get('client_id')).toBe(
      app.clientId,
    );
  });

  it('keeps the login when author cannot be reached, and works again later', async () => {
    const { browser, held } = await signedIn(server, demo);
    const before = held();
    const warn = vi.spyOn(Logger.prototype, 'warn');
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(
      new TypeError('fetch failed', { cause: { code: 'ECONNREFUSED' } }),
    );
    const res = await browser.post('/refresh').expect(502);
    expect(res.text).toContain('author cannot be reached');
    expect(res.text).not.toContain('Test login again');
    expect(warn).toHaveBeenCalledWith('Refresh failed: ECONNREFUSED');
    expect(held()).toBe(before);
    await browser.post('/refresh').expect(303);
    expect(held().accessToken).not.toBe(before.accessToken);
  });

  it('explains a client secret that is no longer valid, and keeps the login', async () => {
    const { app, browser, held } = await signedIn(server, demo);
    await server.pool.query('UPDATE apps SET secret_hash = $2 WHERE client_id = $1', [
      app.clientId,
      'f'.repeat(64),
    ]);
    const res = await browser.post('/refresh').expect(400);
    expect(res.text).toContain('The refresh failed');
    expect(res.text).toContain('invalid_client');
    expect(held()).toBeDefined();
  });

  it.each(['/start-over', '/logout'])('loses to %s at the same time', async path => {
    const { account, app, cookie } = await signedIn(server, demo);
    const token = holdAnswer('/token');
    const refresh = press('/refresh', cookie);
    await token.served; // author has given new tokens, and the demo does not know them yet
    expect((await press(path, cookie)).status).toBe(303);
    token.release();
    const res = await refresh;
    expect([res.status, res.headers.location, cookieOf(res)]).toEqual([303, '/', '']);
    const { text } = await request(demo.address).get('/').set('cookie', cookie);
    expect(text).not.toContain('Hello,');
    expect(text).not.toContain(app.clientId);
    expect(await familiesOf(server, account)).toEqual({ all: 1, revoked: 1 });
  });

  it.each<[string, string, string]>([
    ['"Refresh token", then "Test login again"', '/token', '/refresh'],
    ['"Test login again", then "Refresh token"', '/.well-known/openid-configuration', '/login'],
  ])('lets both go on when they overlap: %s', async (_, held, slow) => {
    const { account, author, browser, cookie, held: login } = await signedIn(server, demo);
    const before = login();
    const answer = holdAnswer(held);
    const first = press(slow, cookie);
    await answer.served;
    const second = await press(slow === '/login' ? '/refresh' : '/login', cookie);
    answer.release();
    const answers = [await first, second];
    expect(answers.map(({ status }) => status)).toEqual([303, 303]);
    // "Back" in the browser: signed in, with tokens that work.
    expect((await browser.get('/')).text).toContain('Refreshed at');
    expect(login().refreshToken).not.toBe(before.refreshToken);
    expect(await familiesOf(server, account)).toEqual({ all: 1, revoked: 0 });
    await browser.post('/refresh').expect(303).expect('location', '/');
    // And the login that was started can still come to its end.
    const authorizationUrl = answers.find(({ headers }) => headers.location !== '/')?.headers
      .location as string;
    const callback = await signInAt(author, account, authorizationUrl);
    await browser.get(pathOf(callback)).expect(303).expect('location', '/');
    expect((await browser.get('/')).text).toContain('Hello,');
  });

  it('does not bring back a login that a failed "Test login again" has ended', async () => {
    const { account, browser, cookie } = await signedIn(server, demo);
    const token = holdAnswer('/token');
    const refresh = press('/refresh', cookie);
    await token.served;
    vi.mocked(globalThis.fetch).mockRejectedValueOnce(new TypeError('fetch failed'));
    expect((await press('/login', cookie)).status).toBe(502);
    token.release();
    expect((await refresh).headers.location).toBe('/');
    expect((await browser.get('/')).text).not.toContain('Hello,');
    expect(await familiesOf(server, account)).toEqual({ all: 1, revoked: 1 });
  });

  it('gives its tokens back when the revocation of a "Log out" at the same time fails', async () => {
    const { account, cookie } = await signedIn(server, demo);
    const [answer, revocation] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()];
    const send = globalThis.fetch;
    let revocations = 0;
    const asked = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      if (String(input).endsWith('/revoke') && ++revocations === 1) {
        await revocation.promise;
        throw new TypeError('fetch failed');
      }
      const res = await send(input, init);
      if (String(input).endsWith('/token')) await answer.promise;
      return res;
    });
    const refresh = press('/refresh', cookie);
    await vi.waitFor(() => expect(asked).toHaveBeenCalled());
    const logout = press('/logout', cookie);
    await vi.waitFor(() => expect(revocations).toBe(1));
    answer.resolve();
    expect((await refresh).headers.location).toBe('/');
    expect(await familiesOf(server, account)).toEqual({ all: 1, revoked: 1 });
    revocation.resolve();
    expect((await logout).status).toBe(303);
    expect(loginOf(demo, cookie)).toBeUndefined();
  });

  it('refuses a post from another site', async () => {
    const { browser, held } = await signedIn(server, demo);
    const before = held();
    for (const path of ['/refresh', '/logout']) {
      await browser.post(path).set('origin', server.url).expect(403);
    }
    expect(held()).toBe(before);
  });
});
