import { randomUUID } from 'node:crypto';
import { Logger } from '@nestjs/common';
import * as oidc from 'openid-client';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { ACTOR, appInput, CALLBACK, type ParamChanges } from '../../test/apps.js';
import { addAccount, continuation, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import {
  exchange,
  exchangeParams,
  newCode,
  newScene,
  partsOf,
  postToken,
  type Scene,
} from '../../test/token-client.js';
import type { AppInput } from '../apps/app-input.js';
import { AppsService } from '../apps/apps.service.js';
import { AuditLog } from '../audit/audit-log.js';
import { providerMetadata } from '../oauth/metadata.js';
import { newOpaque } from '../opaque.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import { UsersRepository } from '../users/users.repository.js';

const API = 'https://api.example';
const DISCOVERY = ['/.well-known/openid-configuration', '/.well-known/oauth-authorization-server'];

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
});
afterAll(() => server.close());
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const refreshTokensOf = async ({ grant }: Scene) =>
  (await server.pool.query('SELECT * FROM refresh_tokens WHERE subject = $1', [grant.userId])).rows;
const basic = (id: string, secret: string) => ({
  authorization: `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`,
});
/** The code still works: nothing used it. */
const expectUsable = (scene: Scene, code: string) => exchange(server, scene, code).expect(200);

describe('discovery', () => {
  it.each(DISCOVERY)('%s is the public metadata, as JSON', async path => {
    const res = await request(server.address).get(path).set('accept', 'text/html').expect(200);
    expect(res.headers['content-type']).toMatch(/^application\/json/);
    expect(res.body).toEqual(providerMetadata(server.url));
  });
});

describe('a login with openid-client', () => {
  /** What an app does, with a client that we did not write. */
  async function fullLogin(input: AppInput, options: { oauth2?: boolean; post?: boolean } = {}) {
    const ada = await addAccount(server);
    const { app, secret } = await server.app.get(AppsService).create(input, ACTOR);
    const auth =
      secret === undefined
        ? oidc.None()
        : (options.post ? oidc.ClientSecretPost : oidc.ClientSecretBasic)(secret);
    const config = await oidc.discovery(new URL(server.url), app.clientId, undefined, auth, {
      algorithm: options.oauth2 ? 'oauth2' : 'oidc',
      // Plain http on loopback, and check the signature of the ID token against the JWKS.
      execute: [oidc.allowInsecureRequests, oidc.enableNonRepudiationChecks],
      // Connects by address and keeps the issuer, like `server.address` for the other clients.
      [oidc.customFetch]: (url, init) =>
        fetch(url.replace(server.url, server.address), init as RequestInit),
    });
    const pkceCodeVerifier = oidc.randomPKCECodeVerifier();
    const [state, nonce] = [oidc.randomState(), oidc.randomNonce()];
    const start = oidc.buildAuthorizationUrl(config, {
      redirect_uri: CALLBACK,
      scope: 'openid profile',
      code_challenge: await oidc.calculatePKCECodeChallenge(pkceCodeVerifier),
      code_challenge_method: 'S256',
      state,
      nonce,
    });
    const browser = openBrowser(server);
    const form = String((await browser.get(start.pathname + start.search)).headers.location);
    const request = new URL(form, server.url).searchParams.get('request')!;
    const page = await login(browser, ada, { request }).expect(200);
    const back = await browser.get(continuation(page)).expect(303);
    const tokens = await oidc.authorizationCodeGrant(
      config,
      new URL(String(back.headers.location)),
      { pkceCodeVerifier, expectedNonce: nonce, expectedState: state, idTokenExpected: true },
    );
    return { ada, app, nonce, tokens };
  }

  it('works end to end with openid-client', async () => {
    const before = Math.floor(Date.now() / 1000);
    const { ada, app, nonce, tokens } = await fullLogin(appInput({ audience: API }));
    const id = tokens.claims()!;
    expect(id).toMatchObject({
      iss: server.url,
      sub: ada.id,
      aud: app.clientId,
      amr: ['pwd'],
      nonce,
    });
    expect(id.auth_time).toBeGreaterThanOrEqual(before);
    expect(id).not.toHaveProperty('email');
    expect(id).not.toHaveProperty('name');
    expect(partsOf(tokens.id_token!).header).toMatchObject({ alg: 'RS256', typ: 'JWT' });
    const access = partsOf(tokens.access_token);
    expect(access.header).toMatchObject({ alg: 'Ed25519', typ: 'at+jwt' });
    expect(access.claims).toMatchObject({
      aud: API,
      sub: ada.id,
      client_id: app.clientId,
      sid: id.sid,
      scope: 'openid profile',
    });
    expect(tokens.scope).toBe('openid profile');
    expect(tokens.expires_in).toBe(300);
    expect(tokens.refresh_token).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it.each<[string, Partial<AppInput>, Parameters<typeof fullLogin>[1]]>([
    ['the secret in the body', {}, { post: true }],
    ['no secret, for a public app', { type: 'public' }, { oauth2: true }],
  ])('works with %s', async (_, changes, options) => {
    const { ada, tokens } = await fullLogin(appInput(changes), options);
    expect(tokens.claims()?.sub).toBe(ada.id);
  });
});

describe('/token with a code', () => {
  it('uses the issuer as audience when the app has none', async () => {
    const scene = await newScene(server);
    const { body } = await exchange(server, scene, await newCode(server, scene)).expect(200);
    expect(partsOf(body.access_token).claims.aud).toBe(server.url);
  });

  it('answers with the names of the standard, and nothing else', async () => {
    const scene = await newScene(server);
    const { body } = await exchange(server, scene, await newCode(server, scene)).expect(200);
    expect(body).toEqual({
      access_token: expect.any(String),
      token_type: 'Bearer',
      expires_in: 300,
      scope: 'openid profile',
      refresh_token: expect.any(String),
      id_token: expect.any(String),
    });
  });

  it('gives an ID token only with openid, and a refresh token with any scope', async () => {
    const scene = await newScene(
      server,
      { extraScopes: ['notes:read'] },
      { scope: ['notes:read'] },
    );
    const { body } = await exchange(server, scene, await newCode(server, scene)).expect(200);
    expect(body).not.toHaveProperty('id_token');
    expect(body.refresh_token).toEqual(expect.any(String));
    expect(body.scope).toBe('notes:read');
  });

  it('gives no refresh token and stores none when refresh is off', async () => {
    const scene = await newScene(
      server,
      { refreshEnabled: false },
      { scope: ['openid', 'offline_access'] },
    );
    const { body } = await exchange(server, scene, await newCode(server, scene)).expect(200);
    expect(body).not.toHaveProperty('refresh_token');
    expect(body).toMatchObject({ id_token: expect.any(String), scope: 'openid offline_access' });
    expect(await refreshTokensOf(scene)).toEqual([]);
  });

  it('accepts a call from another site, without redirect_uri or with empty parameters', async () => {
    const scene = await newScene(server);
    const params = exchangeParams(scene, await newCode(server, scene), { redirect_uri: null });
    const headers = { origin: 'https://app.example', 'sec-fetch-site': 'cross-site' };
    await postToken(server, params, headers).expect(200);
    const code = ['', await newCode(server, scene), ''];
    await exchange(server, scene, 'x', { code, redirect_uri: '', resource: '' }).expect(200);
  });

  it('accepts a resource only when it is the audience of the app', async () => {
    const scene = await newScene(server, { audience: API });
    const code = await newCode(server, scene);
    const other = await exchange(server, scene, code, { resource: `${API}/` }).expect(400);
    expect(other.body.error).toBe('invalid_target');
    await exchange(server, scene, code, { resource: API }).expect(200);
    const none = await newScene(server);
    const refused = await exchange(server, none, await newCode(server, none), { resource: API });
    expect(refused.body.error).toBe('invalid_target');
  });
});

describe('/token with a request that is not good', () => {
  const VERIFIER_OF_ANOTHER = 'x'.repeat(43);
  type Refusal = [string, (scene: Scene) => Promise<ParamChanges> | ParamChanges, number, string];
  it.each<Refusal>([
    ['wrong verifier', () => ({ code_verifier: VERIFIER_OF_ANOTHER }), 400, 'invalid_grant'],
    [
      'another client',
      async () => {
        const other = await newScene(server);
        return { client_id: other.app.clientId, client_secret: other.secret! };
      },
      400,
      'invalid_grant',
    ],
    ['wrong redirect_uri', () => ({ redirect_uri: `${CALLBACK}/` }), 400, 'invalid_grant'],
    ['wrong secret', () => ({ client_secret: newOpaque() }), 401, 'invalid_client'],
  ])('refuses a code with %s and leaves it usable', async (_, changes, status, error) => {
    const scene = await newScene(server);
    const code = await newCode(server, scene);
    const res = await exchange(server, scene, code, await changes(scene)).expect(status);
    expect(res.body).toEqual({ error, error_description: expect.any(String) });
    expect(await refreshTokensOf(scene)).toEqual([]);
    await expectUsable(scene, code);
  });

  it('says the same of every code that it does not accept', async () => {
    const scene = await newScene(server);
    const used = await newCode(server, scene);
    await expectUsable(scene, used);
    const answers = [
      await exchange(server, scene, newOpaque()),
      await exchange(server, scene, '\u0000'),
      await exchange(server, scene, used),
      await exchange(server, scene, await newCode(server, scene), { code_verifier: 'short' }),
      await exchange(server, scene, await newCode(server, scene), { redirect_uri: 'x' }),
      await exchange(server, await newScene(server), await newCode(server, scene)),
    ];
    const old = await newCode(server, scene);
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 60_000 });
    answers.push(await exchange(server, scene, old));
    for (const { status, body } of answers) {
      expect(status).toBe(400);
      expect(body).toEqual({ error: 'invalid_grant', error_description: expect.any(String) });
    }
    expect(new Set(answers.map(({ body }) => body.error_description)).size).toBe(1);
  });

  it('sends no-store, and 401 with WWW-Authenticate: Basic when Basic credentials fail', async () => {
    const scene = await newScene(server);
    const code = await newCode(server, scene);
    const params = exchangeParams(scene, code, { client_id: null, client_secret: null });
    const { clientId } = scene.app;
    for (const headers of [
      basic(clientId, 'wrong'),
      basic(randomUUID(), 'x'),
      { authorization: '' },
    ]) {
      const res = await postToken(server, params, headers).expect(401);
      expect(res.headers['www-authenticate']).toBe('Basic realm="author"');
      expect(res.headers['cache-control']).toBe('no-store');
      expect(res.body.error).toBe('invalid_client');
    }
    const inBody = await exchange(server, scene, code, { client_secret: 'wrong' }).expect(401);
    expect(inBody.headers).not.toHaveProperty('www-authenticate');
    expect(inBody.headers['cache-control']).toBe('no-store');
    const ok = await postToken(server, params, basic(clientId, scene.secret!)).expect(200);
    expect(ok.headers['cache-control']).toBe('no-store');
  });

  it('refuses a user disabled after login', async () => {
    const scene = await newScene(server);
    const code = await newCode(server, scene);
    await server.app.get(UsersRepository).setDisabled(scene.grant.userId, true);
    const { body } = await exchange(server, scene, code).expect(400);
    expect(body).toEqual({ error: 'invalid_grant', error_description: expect.any(String) });
    const { rows } = await server.pool.query(
      `SELECT FROM refresh_tokens t LEFT JOIN revoked_families r USING (family_id)
        WHERE t.subject = $1 AND r.family_id IS NULL`,
      [scene.grant.userId],
    );
    expect(rows).toEqual([]);
  });

  it('refuses a disabled app like an unknown one', async () => {
    const scene = await newScene(server);
    const unknown = await exchange(server, scene, 'x', { client_id: randomUUID() }).expect(401);
    await server.app.get(AppsService).setDisabled(scene.app.clientId, true, ACTOR);
    const disabled = await exchange(server, scene, 'x').expect(401);
    expect(disabled.body).toEqual(unknown.body);
  });

  it('refuses repeated parameters and unknown grants', async () => {
    const scene = await newScene(server, { audience: API });
    const code = await newCode(server, scene);
    const errorOf = async (changes: ParamChanges) =>
      (await exchange(server, scene, code, changes).expect(400)).body.error;
    for (const name of ['grant_type', 'code', 'client_id', 'resource', 'whatever']) {
      expect(await errorOf({ [name]: [API, API] }), name).toBe('invalid_request');
    }
    for (const name of ['grant_type', 'code', 'code_verifier']) {
      expect(await errorOf({ [name]: null }), name).toBe('invalid_request');
      expect(await errorOf({ [name]: '' }), name).toBe('invalid_request');
    }
    expect(await errorOf({ grant_type: 'password' })).toBe('unsupported_grant_type');
    await expectUsable(scene, code);
  });

  it('checks the parameters, then the client, then the grant, then the code', async () => {
    const scene = await newScene(server);
    const errorOf = async (changes: ParamChanges) =>
      (await exchange(server, scene, 'unknown', changes)).body.error;
    const wrong = { client_secret: 'wrong', grant_type: 'password' };
    expect(await errorOf({ ...wrong, extra: ['1', '2'] })).toBe('invalid_request');
    expect(await errorOf(wrong)).toBe('invalid_client');
    expect(await errorOf({ grant_type: 'password' })).toBe('unsupported_grant_type');
    expect(await errorOf({})).toBe('invalid_grant');
  });

  it('refuses this grant to a service app', async () => {
    const scene = await newScene(server, { type: 'service', redirectUris: [], audience: API });
    const res = await exchange(server, scene, await newCode(server, scene)).expect(400);
    expect(res.body.error).toBe('unauthorized_client');
  });

  it('reads only a form: neither JSON nor the query string', async () => {
    const scene = await newScene(server);
    const code = await newCode(server, scene);
    const params = exchangeParams(scene, code);
    const query = new URLSearchParams(params as Record<string, string>).toString();
    const post = (path: string) =>
      request(server.address).post(path).set('x-forwarded-for', '10.3.0.1');
    for (const res of [
      await post('/token').send(params), // JSON
      await post('/token').type('text').send(query),
      await post('/token'),
      await post(`/token?${query}`).type('form').send('client_id='),
    ]) {
      expect(res.headers['content-type']).toMatch(/^application\/json/);
      expect(res.body.error).toMatch(/^invalid_(request|client)$/);
      expect(res.status).toBe(res.body.error === 'invalid_client' ? 401 : 400);
    }
    await expectUsable(scene, code);
  });

  it('answers in JSON also to a client that prefers HTML', async () => {
    const res = await postToken(server, { grant_type: 'x' }, { accept: 'text/html' }).expect(401);
    expect(res.body).toEqual({ error: 'invalid_client', error_description: expect.any(String) });
  });

  it('answers one address 1200 times per minute', async () => {
    const from = { 'x-forwarded-for': '10.3.0.2' };
    const codes = new Set<number>();
    // In turns: a burst of them all would not fit in the queue of new connections.
    for (let sent = 0; sent < 1200; sent += 100) {
      const turn = Array.from({ length: 100 }, async () => postToken(server, {}, from));
      for (const { status } of await Promise.all(turn)) codes.add(status);
    }
    expect(codes).toEqual(new Set([401]));
    await postToken(server, {}, from).expect(429);
    await postToken(server, {}).expect(401); // another address
  });

  // Any page can send these without being allowed to read the answers.
  it.each(['/token', '/revoke'])('%s counts the pages of other sites apart', async path => {
    const { app } = await newScene(server, {
      type: 'public',
      redirectUris: ['https://spa.example/cb'],
    });
    const address = path === '/token' ? '10.3.0.3' : '10.3.0.4';
    const from = async (origin?: string) => {
      const headers = { 'x-forwarded-for': address, ...(origin !== undefined && { origin }) };
      return (await postToken(server, { client_id: app.clientId }, headers, path)).status;
    };
    for (let sent = 0; sent < 1200; sent += 100) {
      // Each with a name of its own, or none, as a page without a referrer sends it.
      const names = Array.from({ length: 100 }, (_, i) => `https://s${sent + i}.example`);
      expect(await Promise.all(names.map(from))).not.toContain(429);
    }
    expect(await from('https://evil.example')).toBe(429);
    expect(await from('null')).toBe(429);
    expect(await from('https://spa.example')).toBe(400);
    expect(await from()).toBe(400);
  });
});

describe('/token when issuing fails', () => {
  it('answers a plain 500, and the code stays used', async () => {
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const scene = await newScene(server);
    const code = await newCode(server, scene);
    const save = vi
      .spyOn(server.app.get(PgRefreshTokenStore), 'save')
      .mockRejectedValueOnce(new Error('database gone'));
    const res = await exchange(server, scene, code).expect(500);
    expect(res.body).toEqual({ error: 'server_error' });
    expect(save).toHaveBeenCalledOnce();
    expect(String(error.mock.calls[0])).toContain('database gone');
    const again = await exchange(server, scene, code).expect(400);
    expect(again.body.error).toBe('invalid_grant');
    expect(await refreshTokensOf(scene)).toEqual([]);
  });
});

describe('the logs', () => {
  it('hold no code, token, secret or verifier', async () => {
    const methods = ['log', 'warn', 'error', 'debug', 'verbose'] as const;
    const spies = methods.map(name =>
      vi.spyOn(Logger.prototype, name).mockImplementation(() => {}),
    );
    const scene = await newScene(server);
    const code = await newCode(server, scene);
    const { body } = await exchange(server, scene, code).expect(200);
    await exchange(server, scene, code).expect(400); // a replay
    const failing = await newCode(server, scene);
    vi.spyOn(server.app.get(PgRefreshTokenStore), 'save').mockRejectedValueOnce(new Error('gone'));
    await exchange(server, scene, failing).expect(500);
    const { client_secret, code_verifier } = exchangeParams(scene, code);
    await server.app.get(AuditLog).settled();
    const logged = JSON.stringify(spies.flatMap(spy => spy.mock.calls));
    expect(logged).toContain('code.replayed');
    expect(logged).toContain('gone');
    const secrets = [code, failing, client_secret, code_verifier];
    for (const secret of [...secrets, body.access_token, body.refresh_token, body.id_token]) {
      expect(logged).not.toContain(secret);
    }
  });
});
