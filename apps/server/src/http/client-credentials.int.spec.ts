import { keyStoreResolver, verifyJwt } from '@mik3dev/auth-crypto';
import * as oidc from 'openid-client';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ACTOR } from '../../test/apps.js';
import type { ParamChanges } from '../../test/apps.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { clientCredentials, newScene, newService, partsOf } from '../../test/token-client.js';
import { AppsService } from '../apps/apps.service.js';
import { DbKeyStore } from '../keys/db-key-store.js';

const API = 'https://api.example';
const EXTRA = ['jobs:read', 'jobs:run'];

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
});
afterAll(() => server.close());

describe('/token with client_credentials', () => {
  it('client_credentials: sub is the client_id, no refresh token, aud is the API', async () => {
    const service = await newService(server, { extraScopes: EXTRA });
    const { clientId } = service.app;
    const res = await clientCredentials(server, service).expect(200);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body).toEqual({
      access_token: expect.any(String),
      token_type: 'Bearer',
      expires_in: 300,
      scope: 'jobs:read jobs:run',
    });
    const claims = await verifyJwt(
      res.body.access_token,
      keyStoreResolver(server.app.get(DbKeyStore).keyStore),
      { issuer: server.url, audience: API, algorithms: ['Ed25519'], typ: { values: ['at+jwt'] } },
    );
    // Nobody signed in: no `sid`, `amr` or `auth_time`.
    expect(claims).toEqual({
      iss: server.url,
      aud: API,
      sub: clientId,
      client_id: clientId,
      scope: 'jobs:read jobs:run',
      jti: expect.any(String),
      iat: expect.any(Number),
      exp: Number(claims.iat) + 300,
    });
    const { rows } = await server.pool.query('SELECT FROM refresh_tokens WHERE subject = $1', [
      clientId,
    ]);
    expect(rows).toEqual([]);
  });

  it.each(['web', 'public'] as const)('%s apps cannot use client_credentials', async type => {
    const scene = await newScene(server, { type, audience: API, extraScopes: EXTRA });
    const { body } = await clientCredentials(server, scene).expect(400);
    expect(body).toEqual({ error: 'unauthorized_client', error_description: expect.any(String) });
  });

  it.each<[string, ParamChanges, string]>([
    ['everything when it asks for nothing', {}, 'jobs:read jobs:run'],
    ['everything for an empty scope', { scope: '' }, 'jobs:read jobs:run'],
    ['what it asks for', { scope: 'jobs:run' }, 'jobs:run'],
    ['only what the app has', { scope: 'jobs:write jobs:run  jobs:run' }, 'jobs:run'],
    ['no OIDC scope', { scope: 'openid profile email offline_access jobs:read' }, 'jobs:read'],
  ])('grants %s', async (_, changes, scope) => {
    const service = await newService(server, { extraScopes: EXTRA });
    const { body } = await clientCredentials(server, service, changes).expect(200);
    const { claims } = partsOf(body.access_token);
    expect([body.scope, claims.scope]).toEqual([scope, scope]);
  });

  it.each([[EXTRA], [[]]])('refuses to grant nothing of what it asks for (has %j)', async extra => {
    const service = await newService(server, { extraScopes: extra });
    const changes = { scope: 'openid jobs:write' };
    const { body } = await clientCredentials(server, service, changes).expect(400);
    expect(body).toEqual({ error: 'invalid_scope', error_description: expect.any(String) });
  });

  it('gives a token without scope to an app that has none', async () => {
    const { body } = await clientCredentials(server, await newService(server)).expect(200);
    // Absent, and not an empty string.
    expect(body).not.toHaveProperty('scope');
    expect(partsOf(body.access_token).claims).not.toHaveProperty('scope');
  });

  it('accepts a resource only when it is the audience of the app', async () => {
    const service = await newService(server);
    const { body } = await clientCredentials(server, service, { resource: `${API}/` }).expect(400);
    expect(body.error).toBe('invalid_target');
    await clientCredentials(server, service, { resource: API }).expect(200);
  });

  it('needs the secret of an enabled app', async () => {
    const service = await newService(server);
    const refused = async (changes: ParamChanges) =>
      (await clientCredentials(server, service, changes).expect(401)).body.error;
    expect(await refused({ client_secret: 'wrong' })).toBe('invalid_client');
    expect(await refused({ client_secret: null })).toBe('invalid_client');
    await server.app.get(AppsService).setDisabled(service.app.clientId, true, ACTOR);
    expect(await refused({})).toBe('invalid_client');
  });

  it.each([
    ['Basic', oidc.ClientSecretBasic],
    ['the secret in the body', oidc.ClientSecretPost],
  ])('works with openid-client and %s', async (_, auth) => {
    const { app, secret } = await newService(server, { extraScopes: EXTRA });
    const config = await oidc.discovery(
      new URL(server.url),
      app.clientId,
      undefined,
      auth(secret),
      {
        execute: [oidc.allowInsecureRequests],
        [oidc.customFetch]: (url, init) =>
          fetch(url.replace(server.url, server.address), init as RequestInit),
      },
    );
    const tokens = await oidc.clientCredentialsGrant(config, { scope: 'jobs:run', resource: API });
    expect(tokens).toMatchObject({ scope: 'jobs:run', expires_in: 300 });
    expect(tokens).not.toHaveProperty('refresh_token');
  });
});
