import { signJwt } from '@mik3dev/nestjs-auth';
import type { NestExpressApplication } from '@nestjs/platform-express';
import type { Express } from 'express';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { DbKeyStore } from '../../server/src/keys/db-key-store.js';
import { ACTOR } from '../../server/test/apps.js';
import { openBrowser } from '../../server/test/browser.js';
import { startServer, type TestServer } from '../../server/test/harness.js';
import { type Demo, signedIn, startDemo } from '../test/demo.js';

// Written by hand on purpose. A new public route needs a line here, and a reason.
const PUBLIC = [
  'GET /', // the start page, or the page of whoever is signed in
  'GET /call-api', // the page that calls the API, with the token of its own session
  'GET /callback', // where author sends browsers back
  'GET /healthz',
  'POST /login', // sends the browser to author
  'POST /logout', // ends only the session of its own cookie
  'POST /refresh', // the same: only the tokens of its own session
  'POST /start-over', // ends only the session of its own cookie
];

// What else Express runs, in order. A mounted router or app would be one more, and its routes are
// not in `routesOf`: look at anything new here before adding it.
const LAYERS = [
  '', // Nest's request hooks
  '', // the files of public/
  'urlencodedParser',
  '', // Nest's 404
  '', // Nest's error handler
];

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
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** `GET /api/hello` as any app calls it. */
const hello = (authorization?: string) => {
  const call = request(demo.address).get('/api/hello');
  return authorization === undefined ? call : call.set('authorization', authorization);
};

const layersOf = (app: NestExpressApplication) =>
  (app.getHttpAdapter().getInstance() as Express).router.stack;

/** Every registered route, as `METHOD /path`. */
const routesOf = (app: NestExpressApplication): string[] =>
  layersOf(app)
    .flatMap(({ route }) => (route ? [route] : []))
    .flatMap(route => route.stack.map(({ method }) => `${method.toUpperCase()} ${route.path}`));

describe('the API', () => {
  it('GET /api/hello greets the subject of a token for this API', async () => {
    const { account, app, held } = await signedIn(server, demo);
    const { body } = await hello(`Bearer ${held().accessToken}`).expect(200);
    expect(body).toEqual({ hello: account.id, client: app.clientId });
  });

  it('refuses everything else, with a challenge', async () => {
    const other = await signedIn(server, demo, { audience: 'https://other.example' });
    const { accessToken, idToken } = other.held();
    // An error is named only when there was a token (RFC 6750 3.1).
    for (const none of [undefined, 'Bearer', 'Basic YTpi']) {
      await hello(none).expect(401).expect('www-authenticate', 'Bearer realm="api"');
    }
    for (const bad of ['nonsense', accessToken, idToken]) {
      const res = await hello(`Bearer ${bad}`).expect(401);
      expect(res.headers['www-authenticate']).toBe('Bearer realm="api", error="invalid_token"');
      // For apps: not the page that people get.
      expect(res.body).toEqual({ statusCode: 401, message: 'Unauthorized', error: 'Unauthorized' });
    }
  });

  it('refuses an access token that the key for ID tokens signed', async () => {
    const { keyStore } = server.app.get(DbKeyStore);
    const signedWith = async (alg: 'Ed25519' | 'RS256') =>
      signJwt(
        await keyStore.getActiveSigningKey(alg),
        { sub: 'u', client_id: 'c', jti: 'j' },
        { issuer: server.url, audience: `${demo.url}/api`, expiresIn: 60, typ: 'at+jwt' },
      );
    await hello(`Bearer ${await signedWith('Ed25519')}`).expect(200);
    await hello(`Bearer ${await signedWith('RS256')}`).expect(401);
  });

  it('reads the keys of author at its internal address', async () => {
    const asked = vi.spyOn(globalThis, 'fetch'); // before the app, which keeps the function
    const own = await startDemo(server);
    const { held } = await signedIn(server, own);
    const call = request(own.address).get('/api/hello');
    await call.auth(held().accessToken, { type: 'bearer' }).expect(200);
    expect(asked.mock.lastCall?.[0]).toBe(`${server.address}/.well-known/jwks.json`);
    await own.app.close();
  });

  it('says that it cannot tell while the keys of author are out of reach', async () => {
    const { held } = await signedIn(server, demo);
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('author is down'));
    const own = await startDemo(server); // has no keys yet
    const res = await request(own.address)
      .get('/api/hello')
      .auth(held().accessToken, { type: 'bearer' })
      .expect(503);
    expect(res.headers['www-authenticate']).toBeUndefined();
    expect(res.body).toMatchObject({ statusCode: 503 });
    await own.app.close();
  });

  it('is the only one with a challenge: the errors of the pages have none', async () => {
    for (const path of ['/nothing', '/callback', '/api/nothing']) {
      const res = await openBrowser(demo).get(path);
      expect(res.status).toBeGreaterThanOrEqual(400);
      expect(res.headers['www-authenticate']).toBeUndefined();
      expect(res.text).toContain('<a href="/">');
    }
  });

  it('closes every route that is not marked public', async () => {
    const routes = routesOf(demo.app);
    expect(routes).toEqual(expect.arrayContaining([...PUBLIC, 'GET /api/hello']));
    for (const route of routes.filter(name => !PUBLIC.includes(name))) {
      const [method, path] = route.split(' ') as [string, string];
      const res = await fetch(demo.address + path, { method, headers: { origin: demo.url } });
      expect(res.status, route).toBe(401);
    }
  });

  it('has no other way in: every layer that is not a route is a known one', () => {
    const others = layersOf(demo.app).filter(({ route }) => !route);
    expect(others.map(({ handle }) => handle.name)).toEqual(LAYERS);
  });
});

describe('"Call API"', () => {
  it('sends the token over HTTP to its own port, and shows the answer', async () => {
    const { account, app, browser, held } = await signedIn(server, demo);
    expect((await browser.get('/')).text).toMatch(/action="\/call-api"[^]*?Call API</);
    const asked = vi.spyOn(globalThis, 'fetch');
    const { text } = await browser.get('/call-api').expect(200);
    expect(asked.mock.calls[0]?.[0]).toBe(`${demo.address}/api/hello`);
    expect(text).toMatch(/<dt>Status<\/dt>\s*<dd><code>200</);
    expect(text).toContain(`{&quot;hello&quot;:&quot;${account.id}&quot;`);
    expect(text).toContain(`&quot;client&quot;:&quot;${app.clientId}&quot;}`);
    expect(text).not.toContain('WWW-Authenticate');
    expect(text).not.toContain('role="alert"');
    expect(text).not.toContain(held().accessToken);
    expect(text).toContain(`Hello, ${account.name}`); // the rest of the page is still there
  });

  it.each([null, 'https://other.example'])(
    'refuses a token for another audience (%s) and the page says to check "API audience"',
    async audience => {
      const { browser } = await signedIn(server, demo, { audience });
      const { text } = await browser.get('/call-api').expect(200);
      expect(text).toMatch(/<dt>Status<\/dt>\s*<dd><code>401</);
      expect(text).toMatch(/<dt>WWW-Authenticate<\/dt>\s*<dd><code>[^<]*error&#x3D;&quot;inv/);
      const why = /role="alert">([^<]*)</.exec(text)?.[1];
      expect(why).toContain(audience ?? server.url);
      expect(why).toContain('API audience');
      expect(why).toContain(`${demo.url}/api`);
      expect(why).not.toContain('Refresh token'); // a new token would have the same audience
    },
  );

  it('says that a token has expired, and "Refresh token" repairs it', async () => {
    const { browser } = await signedIn(server, demo);
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 301_000 });
    const { text } = await browser.get('/call-api').expect(200);
    expect(text).toMatch(/<dt>Status<\/dt>\s*<dd><code>401</);
    expect(/role="alert">([^<]*)</.exec(text)?.[1]).toMatch(/expired.*Press “Refresh token”/);
    await browser.post('/refresh').expect(303);
    expect((await browser.get('/call-api')).text).toMatch(/<dt>Status<\/dt>\s*<dd><code>200</);
  });

  it('sends whoever has no refresh token to a new login when the token has expired', async () => {
    const { browser } = await signedIn(server, demo, { refreshEnabled: false });
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 301_000 });
    const why = /role="alert">([^<]*)</.exec((await browser.get('/call-api')).text)?.[1];
    expect(why).toMatch(/expired.*Test the login again/);
    expect(why).not.toContain('Refresh token');
  });

  it('only shows a 401 that our copy of the token does not explain', async () => {
    const { browser } = await signedIn(server, demo);
    const send = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) =>
      String(input).endsWith('/api/hello')
        ? Promise.resolve(new Response('<b>no</b>', { status: 401 }))
        : send(input, init),
    );
    const { text } = await browser.get('/call-api').expect(200);
    expect(text).toMatch(/<dt>Status<\/dt>\s*<dd><code>401</);
    expect(text).toContain('&lt;b&gt;no&lt;/b&gt;');
    expect(text).not.toContain('role="alert"');
  });

  it('leads to the start page without a login', async () => {
    await openBrowser(demo).get('/call-api').expect(303).expect('location', '/?forgotten');
  });

  it('keeps working after a key rotation in author', async () => {
    const { browser, held } = await signedIn(server, demo);
    const works = async () =>
      expect((await browser.get('/call-api')).text).toMatch(/Status<\/dt>\s*<dd><code>200</);
    const keyOf = (token: string): unknown =>
      JSON.parse(Buffer.from(token.split('.')[0] as string, 'base64url').toString()).kid;
    await works();
    const before = keyOf(held().accessToken);
    await server.app.get(DbKeyStore).rotate(ACTOR);
    await works(); // the token of the old key
    await browser.post('/refresh').expect(303);
    expect(keyOf(held().accessToken)).not.toBe(before);
    await works();
  });
});
