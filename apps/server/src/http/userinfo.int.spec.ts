import { randomUUID } from 'node:crypto';
import { AuthenticationService } from '@mik3dev/nestjs-auth';
import * as oidc from 'openid-client';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { ACTOR, appInput, editApp } from '../../test/apps.js';
import { startServer, type TestServer } from '../../test/harness.js';
import {
  clientCredentials,
  exchange,
  newCode,
  newScene,
  newService,
  type Scene,
} from '../../test/token-client.js';
import { AppsService } from '../apps/apps.service.js';
import { newOpaque } from '../opaque.js';
import { PgTokenRevocationStore } from '../tokens/pg-token-revocation.store.js';
import { TokenIssuer } from '../tokens/token-issuer.js';
import { UsersRepository } from '../users/users.repository.js';

const API = 'https://api.example';
const INVALID = 'Bearer error="invalid_token"';

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
});
afterAll(() => server.close());
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const bearer = (token: string) => ({ authorization: `Bearer ${token}` });
const userinfo = (headers: Record<string, string>, method: 'get' | 'post' = 'get') =>
  request(server.address)[method]('/userinfo').set(headers);

/** What the app of the scene gets for a new code. */
const tokensOf = async (scene: Scene): Promise<{ access_token: string; id_token: string }> =>
  (await exchange(server, scene, await newCode(server, scene)).expect(200)).body;

/** A user who granted `scope`, and the access token for it. */
async function signedIn(scope = ['openid', 'profile', 'email'], audience: string | null = null) {
  const scene = await newScene(server, { audience }, { scope });
  return { scene, userId: scene.grant.userId, token: (await tokensOf(scene)).access_token };
}

const emailOf = async (id: string) =>
  (await server.app.get(UsersRepository).findById(id))?.email as string;

/** Issued by hand, for what the endpoints would never issue. */
const issue = async (scene: Scene, audience: string | null): Promise<string> => {
  const { userId: subject, ...grant } = scene.grant;
  const issuer = server.app.get(TokenIssuer);
  return (await issuer.issueForUser({ ...grant, subject, audience }, false)).accessToken;
};

describe('/userinfo', () => {
  it('userinfo returns claims by scope', async () => {
    for (const [scope, names] of [
      [['openid'], []],
      [['openid', 'profile'], ['name']],
      [
        ['openid', 'email'],
        ['email', 'email_verified'],
      ],
      [
        ['openid', 'profile', 'email'],
        ['name', 'email', 'email_verified'],
      ],
    ] as const) {
      const { userId, token } = await signedIn([...scope]);
      const all = { name: 'Ada', email: await emailOf(userId), email_verified: false };
      const wanted = Object.entries(all).filter(([name]) =>
        (names as readonly string[]).includes(name),
      );
      for (const method of ['get', 'post'] as const) {
        const res = await userinfo(bearer(token), method).expect(200);
        expect(res.body).toEqual({ sub: userId, ...Object.fromEntries(wanted) });
        expect(res.headers['content-type']).toMatch(/^application\/json/);
        expect(res.headers['cache-control']).toBe('no-store');
      }
    }
  });

  it("userinfo accepts a token issued for the app's API", async () => {
    const { userId, token } = await signedIn(['openid'], API);
    await userinfo(bearer(token)).expect(200, { sub: userId });
  });

  it('works with openid-client, from another site and with any case of the scheme', async () => {
    const { scene, userId, token } = await signedIn(['openid', 'profile'], API);
    const config = await oidc.discovery(
      new URL(server.url),
      scene.app.clientId,
      undefined,
      undefined,
      {
        execute: [oidc.allowInsecureRequests],
        [oidc.customFetch]: (url, init) =>
          fetch(url.replace(server.url, server.address), init as RequestInit),
      },
    );
    expect(await oidc.fetchUserInfo(config, token, userId)).toEqual({ sub: userId, name: 'Ada' });
    const elsewhere = { origin: 'https://app.example', 'sec-fetch-site': 'cross-site' };
    const headers = { ...elsewhere, authorization: `bearer ${token}` };
    await userinfo(headers, 'post').expect(200);
  });

  it('tells about the user as they are now', async () => {
    const { userId, token } = await signedIn(['openid', 'profile']);
    await server.pool.query(`UPDATE users SET name = 'Ada L.' WHERE id = $1`, [userId]);
    await userinfo(bearer(token)).expect(200, { sub: userId, name: 'Ada L.' });
  });

  type Case = [string, () => Promise<Record<string, string>>, number, string];
  it.each<Case>([
    ['no token', async () => ({}), 401, 'Bearer'],
    ['another scheme', async () => ({ authorization: 'Basic YTpi' }), 401, 'Bearer'],
    [
      'tampered',
      async () => {
        const [header, claims, signature] = (await signedIn()).token.split('.');
        const read = JSON.parse(Buffer.from(claims!, 'base64url').toString('utf8'));
        const other = Buffer.from(JSON.stringify({ ...read, sub: randomUUID() }));
        return bearer([header, other.toString('base64url'), signature].join('.'));
      },
      401,
      INVALID,
    ],
    [
      'ID token',
      async () => bearer((await tokensOf(await newScene(server))).id_token),
      401,
      INVALID,
    ],
    ['refresh token', async () => bearer(newOpaque()), 401, INVALID],
    [
      'revoked',
      async () => {
        const { token } = await signedIn();
        const { jti, exp } = JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString());
        await server.app.get(TokenIssuer).revoke({ jti, accessExpiresAt: exp * 1000 });
        return bearer(token);
      },
      401,
      INVALID,
    ],
    [
      'unknown audience',
      async () => bearer(await issue((await signedIn()).scene, 'https://nobody.example')),
      401,
      INVALID,
    ],
    [
      'disabled user',
      async () => {
        const { userId, token } = await signedIn();
        await server.app.get(UsersRepository).setDisabled(userId, true);
        return bearer(token);
      },
      401,
      INVALID,
    ],
    [
      'deleted user',
      async () => {
        const { userId, token } = await signedIn();
        await server.pool.query('DELETE FROM users WHERE id = $1', [userId]);
        return bearer(token);
      },
      401,
      INVALID,
    ],
    [
      'disabled app',
      async () => {
        const { scene, token } = await signedIn();
        await server.app.get(AppsService).setDisabled(scene.app.clientId, true, ACTOR);
        return bearer(token);
      },
      401,
      INVALID,
    ],
    [
      'deleted app',
      async () => {
        const { scene, token } = await signedIn();
        await server.app.get(AppsService).delete(scene.app.clientId, ACTOR);
        return bearer(token);
      },
      401,
      INVALID,
    ],
    [
      'a token without client_id',
      async () => {
        const { userId } = await signedIn();
        const sessions = server.app.get(AuthenticationService);
        const session = await sessions.issueSession(userId, { amr: ['pwd'], scope: ['openid'] });
        return bearer(session.accessToken);
      },
      401,
      INVALID,
    ],
    [
      'no openid scope',
      async () => bearer((await signedIn(['profile', 'email'])).token),
      403,
      'Bearer error="insufficient_scope", scope="openid"',
    ],
    [
      'the token of a service',
      async () => {
        const { body } = await clientCredentials(server, await newService(server)).expect(200);
        return bearer(body.access_token);
      },
      403,
      'Bearer error="insufficient_scope", scope="openid"',
    ],
  ])('userinfo with %s', async (_, headersOf, status, challenge) => {
    const headers = await headersOf();
    for (const method of ['get', 'post'] as const) {
      // Also for a browser: apps call this, and never show it.
      const res = await userinfo({ accept: 'text/html', ...headers }, method).expect(status);
      expect(res.headers['www-authenticate']).toBe(challenge);
      expect(res.headers['cache-control']).toBe('no-store');
      const error = /error="(\w+)"/.exec(challenge)?.[1] ?? 'invalid_request';
      expect(res.body).toEqual({ error });
    }
  });

  it('refuses the old audience of an app, also when another app has it now', async () => {
    const audience = `https://${randomUUID()}.example`;
    const { scene, token } = await signedIn(['openid'], audience);
    await userinfo(bearer(token)).expect(200);
    const service = server.app.get(AppsService);
    await editApp(service, scene.app.clientId, appInput({ audience: API }));
    const other = await signedIn(['openid'], audience);
    await userinfo(bearer(other.token)).expect(200);
    await userinfo(bearer(token)).expect(401);
    await userinfo(bearer(await issue(scene, API))).expect(200);
    await userinfo(bearer(await issue(scene, null))).expect(401); // the issuer: not its audience
  });

  it('asks the database nothing about a token that we did not sign', async () => {
    const { token } = await signedIn(['openid'], API);
    await userinfo(bearer(token)).expect(200); // and the keys are in memory
    const [header, claims, signature] = token.split('.');
    const forged = [header, claims, `${signature!.slice(0, -4)}AAAA`].join('.');
    const queries = [vi.spyOn(server.pool, 'query'), vi.spyOn(server.pool, 'connect')];
    await userinfo(bearer(forged)).expect(401);
    for (const query of queries) expect(query).not.toHaveBeenCalled();
  });

  it('answers one address 1200 times per minute, and the pages of other sites apart', async () => {
    const ask = async (headers: Record<string, string>) =>
      (await userinfo({ 'x-forwarded-for': '10.4.0.3', ...headers })).status;
    // An image, or a `no-cors` fetch: a browser sends no `Origin` with it.
    const image = { 'sec-fetch-site': 'cross-site', 'sec-fetch-dest': 'image' };
    // The last one is also what a browser extension sends, which is no page of any site.
    for (const headers of [image, { 'sec-fetch-site': 'none' }]) {
      for (let sent = 0; sent < 1200; sent += 100) {
        const turn = Array.from({ length: 100 }, () => ask(headers));
        expect(await Promise.all(turn)).not.toContain(429);
      }
      expect(await ask(headers)).toBe(429);
      expect(await ask({ origin: 'https://evil.example' })).toBe(429); // the same as the image
      expect(await ask({ 'sec-fetch-site': 'same-site' })).toBe(429);
    }
    await userinfo({}).expect(401); // another address
  });

  it('refuses a token once it has expired', async () => {
    const { token } = await signedIn();
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 301_000 });
    const res = await userinfo(bearer(token)).expect(401);
    expect(res.headers['www-authenticate']).toBe(INVALID);
  });

  it('ignores an access token in the query string', async () => {
    const { token } = await signedIn();
    const http = request(server.address);
    for (const res of [
      await http.get('/userinfo').query({ access_token: token }),
      await http.post('/userinfo').query({ access_token: token }),
      await http.post('/userinfo').type('form').send({ access_token: token }),
    ]) {
      expect(res.status).toBe(401);
      expect(res.headers['www-authenticate']).toBe('Bearer');
    }
  });

  it('does not blame the token when the database fails', async () => {
    const { token } = await signedIn();
    vi.spyOn(server.app.get(PgTokenRevocationStore), 'isRevoked').mockRejectedValueOnce(
      new Error('database gone'),
    );
    const res = await userinfo(bearer(token)).expect(500);
    expect(res.headers).not.toHaveProperty('www-authenticate');
  });
});
