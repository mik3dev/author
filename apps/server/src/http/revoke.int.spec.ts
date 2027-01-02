import { randomUUID } from 'node:crypto';
import * as oidc from 'openid-client';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { editApp, type ParamChanges } from '../../test/apps.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureWarnings } from '../../test/logs.js';
import {
  clientCredentials,
  exchange,
  firstTokens,
  newCode,
  newScene,
  newService,
  partsOf,
  postToken,
  refresh,
  refreshFamiliesOf,
  revoke,
  type Scene,
} from '../../test/token-client.js';
import { AppsService } from '../apps/apps.service.js';
import { newOpaque } from '../opaque.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import { PgTokenRevocationStore } from '../tokens/pg-token-revocation.store.js';

const API = 'https://api.example';

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
});
afterAll(() => server.close());
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** Whether author itself still takes the access token. */
const userinfoStatus = async (token: string): Promise<number> =>
  (await request(server.address).get('/userinfo').set('authorization', `Bearer ${token}`)).status;

const expectAlive = async (scene: Scene): Promise<void> =>
  expect(await refreshFamiliesOf(server, scene)).toEqual({ all: 1, revoked: 0 });
const expectEnded = async (scene: Scene): Promise<void> =>
  expect(await refreshFamiliesOf(server, scene)).toEqual({ all: 1, revoked: 1 });

const INVALID_GRANT = { error: 'invalid_grant', error_description: expect.any(String) };

describe('/revoke', () => {
  it('revokes refresh and access tokens; unknown ones answer 200', async () => {
    const scene = await newScene(server);
    const issued = await exchange(server, scene, await newCode(server, scene)).expect(200);
    const { access_token, refresh_token, id_token } = issued.body;

    // Nothing of these is a live token of ours.
    const noAudience = `a.${Buffer.from('{"aud":""}').toString('base64url')}.c`;
    const strange = [newOpaque(), 'x', '\u0000', 'a.b.c', noAudience, id_token, `${access_token}x`];
    for (const token of strange) {
      const res = await revoke(server, scene, token).expect(200);
      expect(res.text).toBe('');
      expect(res.headers['cache-control']).toBe('no-store');
    }
    await expectAlive(scene);
    expect(await userinfoStatus(access_token)).toBe(200);

    await revoke(server, scene, refresh_token).expect(200);
    await expectEnded(scene);
    expect((await refresh(server, scene, refresh_token).expect(400)).body).toEqual(INVALID_GRANT);
    // It lives 5 minutes at most, and does not go with its refresh token.
    expect(await userinfoStatus(access_token)).toBe(200);

    await revoke(server, scene, access_token).expect(200);
    expect(await userinfoStatus(access_token)).toBe(401);

    // Again: a client that lost the answer may repeat it.
    await revoke(server, scene, refresh_token).expect(200);
    await revoke(server, scene, access_token).expect(200);
  });

  it('refuses to revoke a token of another client and leaves it working', async () => {
    const [scene, other] = [await newScene(server), await newScene(server)];
    const { access_token, refresh_token } = await firstTokens(server, scene);
    for (const token of [access_token, refresh_token]) {
      expect((await revoke(server, other, token).expect(400)).body).toEqual(INVALID_GRANT);
    }
    expect(await userinfoStatus(access_token)).toBe(200);
    const { body } = await refresh(server, scene, refresh_token).expect(200);
    // A used one neither: it would end the session.
    expect((await revoke(server, other, refresh_token).expect(400)).body).toEqual(INVALID_GRANT);
    await refresh(server, scene, body.refresh_token).expect(200);
  });

  describe('an access token whose audience is not registered any more', () => {
    /** Does `during` while the app has another audience. The status of the token afterwards. */
    async function whileElsewhere(during: (scene: Scene, token: string) => Promise<unknown>) {
      const scene = await newScene(server, { audience: `https://${randomUUID()}.example` });
      const { access_token } = await firstTokens(server, scene);
      const { clientId } = scene.app;
      await editApp(server.app.get(AppsService), clientId, { ...scene.input, audience: API });
      expect(await userinfoStatus(access_token)).toBe(401);
      await during(scene, access_token);
      await editApp(server.app.get(AppsService), clientId, scene.input);
      return userinfoStatus(access_token);
    }

    it('works again with its audience', async () => {
      expect(await whileElsewhere(async () => undefined)).toBe(200);
    });

    it('is revoked for good', async () => {
      const revoked = whileElsewhere((scene, token) => revoke(server, scene, token).expect(200));
      expect(await revoked).toBe(401);
    });

    it('is not revoked by another client', async () => {
      const other = await newScene(server);
      const kept = whileElsewhere(async (_, token) => {
        const { body } = await revoke(server, other, token).expect(400);
        expect(body).toEqual(INVALID_GRANT);
      });
      expect(await kept).toBe(200);
    });
  });

  it('ends the family of a used token, which is no replay', async () => {
    const reused = captureWarnings(server, 'refresh.reused');
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    const { body } = await refresh(server, scene, refresh_token).expect(200);
    await revoke(server, scene, refresh_token).expect(200);
    await expectEnded(scene);
    await refresh(server, scene, body.refresh_token).expect(400);
    expect(await reused()).toEqual([]);
  });

  it('stops a refresh that has stored its new token and not used the old one yet', async () => {
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    const store = server.app.get(PgRefreshTokenStore);
    const save = store.save.bind(store);
    vi.spyOn(store, 'save').mockImplementationOnce(async record => {
      await save(record);
      await revoke(server, scene, refresh_token).expect(200);
    });
    const { body } = await refresh(server, scene, refresh_token).expect(400);
    expect(body).toEqual(INVALID_GRANT);
    await expectEnded(scene);
  });

  it('ends a refresh that has used its token and not answered yet', async () => {
    const reused = captureWarnings(server, 'refresh.reused');
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    const store = server.app.get(PgRefreshTokenStore);
    const consume = store.consume.bind(store);
    vi.spyOn(store, 'consume').mockImplementationOnce(async (...args) => {
      const result = await consume(...args);
      await revoke(server, scene, refresh_token).expect(200);
      return result;
    });
    // The refresh was first, so it gets its answer. The new token is worth nothing.
    const { body } = await refresh(server, scene, refresh_token).expect(200);
    expect(body.refresh_token).not.toBe(refresh_token);
    const next = await refresh(server, scene, body.refresh_token).expect(400);
    expect(next.body).toEqual(INVALID_GRANT);
    await expectEnded(scene);
    expect(await reused()).toEqual([]);
  });

  it('ignores what has expired, but a used token still ends its family', async () => {
    const scene = await newScene(server);
    const { access_token, refresh_token } = await firstTokens(server, scene);
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 8 * 24 * 3_600_000 });
    await revoke(server, scene, access_token).expect(200);
    const { rows } = await server.pool.query('SELECT FROM revoked_jtis WHERE jti = $1', [
      partsOf(access_token).claims.jti,
    ]);
    expect(rows).toEqual([]);
    // Never used, so no token came after it: nothing is left to end.
    await revoke(server, scene, refresh_token).expect(200);
    await expectAlive(scene);

    vi.useRealTimers();
    await refresh(server, scene, refresh_token).expect(200);
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 8 * 24 * 3_600_000 });
    await revoke(server, scene, refresh_token).expect(200);
    await expectEnded(scene);
  });

  it.each(['refresh_token', 'access_token', 'whatever', ''])(
    'finds the token whatever the hint says (%j)',
    async hint => {
      const scene = await newScene(server);
      const { access_token, refresh_token } = await firstTokens(server, scene);
      await revoke(server, scene, access_token, { token_type_hint: hint }).expect(200);
      expect(await userinfoStatus(access_token)).toBe(401);
      await revoke(server, scene, refresh_token, { token_type_hint: hint }).expect(200);
      await expectEnded(scene);
    },
  );

  it('works for public and service apps, and for tokens of an API', async () => {
    const spa = await newScene(server, { type: 'public', audience: API });
    const tokens = await firstTokens(server, spa);
    await revoke(server, spa, tokens.access_token).expect(200);
    expect(await userinfoStatus(tokens.access_token)).toBe(401);
    await revoke(server, spa, tokens.refresh_token).expect(200);
    await expectEnded(spa);

    const service = await newService(server);
    const { access_token } = (await clientCredentials(server, service).expect(200)).body;
    expect(await userinfoStatus(access_token)).toBe(403); // alive: it only lacks the scope
    await revoke(server, service, access_token).expect(200);
    expect(await userinfoStatus(access_token)).toBe(401);
  });

  it.each([
    ['Basic', oidc.ClientSecretBasic],
    ['the secret in the body', oidc.ClientSecretPost],
  ])('works with openid-client and %s', async (_, auth) => {
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    const { clientId } = scene.app;
    const config = await oidc.discovery(
      new URL(server.url),
      clientId,
      undefined,
      auth(scene.secret!),
      {
        execute: [oidc.allowInsecureRequests],
        [oidc.customFetch]: (url, init) =>
          fetch(url.replace(server.url, server.address), init as RequestInit),
      },
    );
    await oidc.tokenRevocation(config, refresh_token);
    await expectEnded(scene);
  });
});

describe('/revoke with a request that is not good', () => {
  it.each<[string, ParamChanges, number, string]>([
    ['a wrong secret', { client_secret: 'wrong' }, 401, 'invalid_client'],
    ['no secret', { client_secret: null }, 401, 'invalid_client'],
    ['an unknown client', { client_id: randomUUID() }, 401, 'invalid_client'],
    ['no token', { token: null }, 400, 'invalid_request'],
    ['an empty token', { token: '' }, 400, 'invalid_request'],
    ['a repeated parameter', { token_type_hint: ['a', 'b'] }, 400, 'invalid_request'],
  ])('refuses %s, and revokes nothing', async (_, changes, status, error) => {
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    const res = await revoke(server, scene, refresh_token, changes).expect(status);
    expect(res.body).toEqual({ error, error_description: expect.any(String) });
    await expectAlive(scene);
  });

  it('takes a repeated token for an error, and an empty copy for none', async () => {
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    const send = (token: string[]) => revoke(server, scene, 'x', { token });
    expect((await send([refresh_token, 'x']).expect(400)).body.error).toBe('invalid_request');
    await expectAlive(scene);
    await send(['', refresh_token]).expect(200);
    await expectEnded(scene);
  });

  it('reads only a form: neither JSON nor the query string', async () => {
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    const params = {
      token: refresh_token,
      client_id: scene.app.clientId,
      client_secret: scene.secret,
    };
    const post = () => request(server.address).post('/revoke').set('x-forwarded-for', '10.4.0.1');
    expect((await post().send(params).expect(400)).body.error).toBe('invalid_request');
    expect((await post().query(params).expect(400)).body.error).toBe('invalid_request');
    const inQuery = await post().query(params).type('form').send('token=').expect(401);
    expect(inQuery.body.error).toBe('invalid_client');
    await expectAlive(scene);
  });

  it('does not say that it is done when the database fails', async () => {
    const scene = await newScene(server);
    const { access_token } = await firstTokens(server, scene);
    vi.spyOn(server.app.get(PgTokenRevocationStore), 'revoke').mockRejectedValueOnce(
      new Error('database gone'),
    );
    await revoke(server, scene, access_token).expect(500);
    expect(await userinfoStatus(access_token)).toBe(200);
  });

  it('answers one address 1200 times per minute, apart from /token', async () => {
    const from = { 'x-forwarded-for': '10.4.0.2' };
    const send = async () => (await postToken(server, {}, from, '/revoke')).status;
    const codes = new Set<number>();
    // In turns: a burst of them all would not fit in the queue of new connections.
    for (let sent = 0; sent < 1200; sent += 100) {
      for (const code of await Promise.all(Array.from({ length: 100 }, send))) codes.add(code);
    }
    expect(codes).toEqual(new Set([401]));
    expect(await send()).toBe(429);
    await postToken(server, {}, from).expect(401);
  });
});
