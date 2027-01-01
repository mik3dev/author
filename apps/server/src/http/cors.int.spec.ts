import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { type IncomingMessage, request as httpRequest } from 'node:http';
import { Logger } from '@nestjs/common';
import { getStorageToken, type ThrottlerStorage } from '@nestjs/throttler';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { ACTOR, addApp, authorizeUrl } from '../../test/apps.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { AppsRepository } from '../apps/apps.repository.js';
import { AppsService } from '../apps/apps.service.js';
import { DbKeyStore } from '../keys/db-key-store.js';

/** Every endpoint that apps call, and the methods that it has. */
const ENDPOINTS = [
  ['/token', ['POST']],
  ['/revoke', ['POST']],
  ['/userinfo', ['GET', 'POST']],
  ['/.well-known/openid-configuration', ['GET']],
  ['/.well-known/oauth-authorization-server', ['GET']],
  ['/.well-known/jwks.json', ['GET']],
] as const;
const PATHS = ENDPOINTS.map(([path]) => path);
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
type Method = 'GET' | 'POST' | 'PUT' | 'OPTIONS';

let server: TestServer;
/** The origin of a public app. */
let spa: string;
beforeAll(async () => {
  server = await startServer();
  spa = await newOrigin('public');
});
afterAll(() => server.close());
afterEach(() => vi.restoreAllMocks());

/** The origin of a new app of this type. */
async function newOrigin(type: 'public' | 'web'): Promise<string> {
  const origin = `https://${randomUUID()}.example`;
  await addApp(server, { type, redirectUris: [`${origin}/cb`] });
  return origin;
}

let addresses = 0;
function send(method: Method, path: string, headers: Record<string, string> = {}) {
  const from = `10.5.0.${++addresses % 256}`;
  const http = request(server.address);
  const sent = http[method.toLowerCase() as Lowercase<Method>](path);
  return sent.set({ 'x-forwarded-for': from, ...headers });
}

const preflight = (path: string, origin: string) =>
  send('OPTIONS', path, {
    origin,
    'access-control-request-method': 'POST',
    'access-control-request-headers': 'authorization',
  });

interface Answer {
  headers: Record<string, string>;
}
const corsHeadersOf = ({ headers }: Answer): string[] =>
  Object.keys(headers).filter(name => name.startsWith('access-control-'));

function expectAllowed(res: Answer, origin: string): void {
  expect(res.headers['access-control-allow-origin']).toBe(origin);
  expect(res.headers).not.toHaveProperty('access-control-allow-credentials');
  expect(res.headers.vary).toBe('Origin');
}
function expectNotAllowed(res: Answer): void {
  expect(corsHeadersOf(res)).toEqual([]);
  expect(res.headers.vary).toBe('Origin');
}

describe('CORS', () => {
  it('CORS: allows the origin of a public app without credentials, not that of a web app, and never on /authorize', async () => {
    const web = await newOrigin('web');
    for (const [path, [method]] of ENDPOINTS) {
      const res = await send(method, path, { origin: spa });
      expectAllowed(res, spa);
      // Without this, a page cannot read why its token was refused.
      expect(res.headers['access-control-expose-headers']).toBe('WWW-Authenticate');
      expectNotAllowed(await send(method, path, { origin: web }));
      expectNotAllowed(await preflight(path, web));
    }
    const app = await addApp(server, { type: 'public', redirectUris: [`${spa}/cb`] });
    const authorize = authorizeUrl(app, { redirect_uri: `${spa}/cb` });
    for (const res of [
      await send('GET', authorize, { origin: spa }).expect(303),
      await send('POST', '/authorize', { origin: spa }),
      await preflight('/authorize', spa),
      await send('GET', '/login', { origin: spa }),
      await send('GET', '/healthz', { origin: spa }),
    ]) {
      expect(corsHeadersOf(res)).toEqual([]);
    }
  });

  it('wants exactly the origin of an enabled app', async () => {
    const { host } = new URL(spa);
    for (const origin of [
      'null',
      '*',
      `${spa}/`,
      `${spa}:443`,
      `${spa}:8443`,
      `${spa}.evil.example`,
      `http://${host}`,
      `https://www.${host}`,
      `https://${host.toUpperCase()}`,
      `${spa}, ${spa}`,
      server.url,
    ]) {
      expectNotAllowed(await send('GET', PATHS[3], { origin }));
      expectNotAllowed(await preflight(PATHS[0], origin));
    }
    const own = `https://${randomUUID()}.example`;
    const app = await addApp(server, { type: 'public', redirectUris: [`${own}/cb`] });
    expectAllowed(await send('GET', PATHS[3], { origin: own }), own);
    await server.app.get(AppsService).setDisabled(app.clientId, true, ACTOR);
    expectNotAllowed(await send('GET', PATHS[3], { origin: own }));
  });

  it.each(ENDPOINTS)('answers a preflight of %s with its methods', async (path, methods) => {
    const res = await preflight(path, spa).expect(204);
    expectAllowed(res, spa);
    expect(res.text).toBe('');
    expect(res.headers['access-control-allow-methods']).toBe(methods.join(', '));
    expect(res.headers['access-control-allow-headers']).toBe('Authorization, Content-Type');
    expect(res.headers['access-control-max-age']).toBe('600');
    // They are the methods that the route really has.
    for (const method of ['GET', 'POST', 'PUT'] as const) {
      const { status } = await send(method, path);
      expect(status === 404, method).toBe(!(methods as readonly string[]).includes(method));
    }
  });

  it.each([PATHS[3], PATHS[4]])('lets a browser keep %s only if it may read it', async path => {
    // Or an app that is registered a moment later would get the refusal again, from the cache.
    const refused = await send('GET', path, { origin: 'https://not-yet.example' }).expect(200);
    expect(refused.headers['cache-control']).toBe('no-store');
    const allowed = await send('GET', path, { origin: spa }).expect(200);
    expect(allowed.headers['cache-control']).toBe('public, max-age=300');
  });

  it('says that the answer depends on the origin also when there is none', async () => {
    const lookUp = vi.spyOn(server.app.get(AppsRepository), 'isPublicOrigin');
    for (const [path, [method]] of ENDPOINTS) {
      expectNotAllowed(await send(method, path));
      expectNotAllowed(await send('PUT', path).expect(404));
    }
    expect(lookUp).not.toHaveBeenCalled();
    const { headers } = await send('GET', PATHS[5]);
    expect(headers['cache-control']).toBe('public, max-age=300'); // this is why
    const cached = await send('GET', PATHS[5], { origin: spa, 'if-none-match': headers.etag! });
    expect(cached.status).toBe(304);
    expectAllowed(cached, spa);
  });
});

describe('errors of the endpoints that apps call', () => {
  type Case = [string, () => PromiseLike<request.Response>, number, string];
  const html = () => ({ origin: spa, accept: 'text/html' });
  it.each<Case>([
    [
      'a body that cannot be parsed',
      () =>
        send('POST', '/token', { ...html(), ...FORM, 'content-encoding': 'gzip' }).send('secret'),
      400,
      'invalid_request',
    ],
    ['another method', () => send('GET', '/token', html()), 404, 'invalid_request'],
    [
      'a body that is too large',
      () => send('POST', '/revoke', { ...html(), ...FORM }).send(`a=${'secret'.repeat(2000)}`),
      413,
      'invalid_request',
    ],
    [
      'an encoding that is not supported',
      () =>
        send('POST', '/userinfo', { ...html(), ...FORM, 'content-encoding': 'secret' }).send('a=1'),
      415,
      'invalid_request',
    ],
    [
      'too many requests',
      () => {
        const storage = server.app.get<ThrottlerStorage>(getStorageToken());
        const blocked = { totalHits: 2, timeToExpire: 1, isBlocked: true, timeToBlockExpire: 1 };
        vi.spyOn(storage, 'increment').mockResolvedValueOnce(blocked);
        return send('POST', '/token', { ...html(), ...FORM });
      },
      429,
      'temporarily_unavailable',
    ],
    [
      'a failure of ours',
      () => {
        const apps = server.app.get(AppsRepository);
        vi.spyOn(apps, 'findByClientId').mockRejectedValueOnce(new Error('secret'));
        return send('POST', '/token', { ...html(), ...FORM }).send('client_id=x');
      },
      500,
      'server_error',
    ],
    [
      'a failure of the library',
      () => {
        const { keyStore } = server.app.get(DbKeyStore);
        vi.spyOn(keyStore, 'getVerificationKeys').mockRejectedValueOnce(new Error('secret'));
        return send('GET', '/.well-known/jwks.json', html());
      },
      500,
      'server_error',
    ],
  ])('%s: JSON, with the CORS headers', async (_, ask, status, error) => {
    vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const res = await ask();
    expect(res.status).toBe(status);
    expect(res.headers['content-type']).toMatch(/^application\/json/);
    expect(res.text).toBe(JSON.stringify({ error }));
    // The JWKS route says that its answer may be cached before it knows whether it has one.
    expect(res.headers['cache-control']).toBe('no-store');
    expectAllowed(res, spa);
  });

  it('keeps the code that an error has', async () => {
    const token = await send('POST', '/token', { ...html(), ...FORM }).expect(401);
    expect(token.body).toEqual({ error: 'invalid_client', error_description: expect.any(String) });
    expectAllowed(token, spa);
    const userinfo = await send('GET', '/userinfo', { ...html(), authorization: 'Bearer x' });
    expect(userinfo.body).toEqual({ error: 'invalid_token' });
    expectAllowed(userinfo, spa);
  });

  it('answers when the database fails during the look-up of the origin', async () => {
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const lookUp = vi.spyOn(server.app.get(AppsRepository), 'isPublicOrigin');
    for (const [path, [method]] of ENDPOINTS) {
      for (const ask of [() => send(method, path, html()), () => preflight(path, spa)]) {
        lookUp.mockRejectedValueOnce(new Error('database gone'));
        const res = await ask().expect(500);
        expect(res.text).toBe('{"error":"server_error"}');
        expectNotAllowed(res);
      }
    }
    expect(String(error.mock.calls[0])).toContain('database gone');
  });

  it('leaves the other addresses alone', async () => {
    const page = await send('GET', '/tokens', html()).expect(404);
    expect(page.headers['content-type']).toMatch(/^text\/html/);
    const other = await send('POST', '/healthz', { origin: spa }).expect(404);
    expect(other.body).toEqual({ message: 'invalid request' });
    expect(other.headers).not.toHaveProperty('vary');
  });
});

describe('the addresses of these endpoints', () => {
  /** The status and the headers for a request target that no client would send as it is. */
  async function raw(target: string): Promise<IncomingMessage> {
    const { port } = new URL(server.url);
    const headers = { ...FORM, origin: spa, 'x-forwarded-for': '10.5.1.1' };
    const sent = httpRequest({ host: '127.0.0.1', port, method: 'POST', path: target, headers });
    const [res] = (await once(sent.end(), 'response')) as [IncomingMessage];
    res.resume();
    return res;
  }

  it.each([
    ['/token', true],
    ['/TOKEN', true],
    ['/Token/', true],
    ['/token?a=/x', true],
    ['http://elsewhere.example/token', true],
    ['/token//', false],
    ['//token', false],
    ['/%74oken', false],
    ['/token/x', false],
    ['/x/token', false],
    ['/token.', false],
    ['/token%2F', false],
  ])('are what Express routes: %s', async (target, routed) => {
    const { statusCode, headers } = await raw(target);
    // Whoever reaches the route has to say who it is.
    expect(statusCode).toBe(routed ? 401 : 404);
    expect(headers['access-control-allow-origin']).toBe(routed ? spa : undefined);
    expect(headers.vary).toBe(routed ? 'Origin' : undefined);
  });

  it('takes the dot in an address for a dot', async () => {
    const res = await send('GET', '/.well-known/jwksxjson', { origin: spa }).expect(404);
    expect(corsHeadersOf(res)).toEqual([]);
    expectAllowed(await send('GET', '/.Well-Known/JWKS.json/', { origin: spa }).expect(200), spa);
  });
});
