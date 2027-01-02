import { Logger } from '@nestjs/common';
import type { PoolClient } from 'pg';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { ACTOR, editApp } from '../../test/apps.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { untilBlockedBy } from '../../test/locks.js';
import {
  firstTokens,
  newCode,
  newScene,
  refresh,
  refreshFamiliesOf,
  type Scene,
} from '../../test/token-client.js';
import { SsoService } from '../sso/sso.service.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import type { AppInput } from './app-input.js';
import { AppsService } from './apps.service.js';

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
});
afterAll(() => server.close());
afterEach(() => {
  vi.restoreAllMocks();
});

const apps = () => server.app.get(AppsService);
const store = () => server.app.get(PgRefreshTokenStore);
const familiesOf = (scene: Scene) => refreshFamiliesOf(server, scene);
const newSignIn = () =>
  newScene(
    server,
    { audience: 'https://api.example', extraScopes: ['notes:read', 'notes:write'] },
    { scope: ['openid', 'notes:read'] },
  );

type Change = (scene: Scene) => Promise<unknown>;
const edit =
  (changes: Partial<AppInput>): Change =>
  ({ app, input }) =>
    editApp(apps(), app.clientId, { ...input, ...changes });

const NARROWING: [string, Change][] = [
  ['remove a scope', edit({ extraScopes: ['notes:read', 'other'] })],
  ['change the audience', edit({ audience: 'https://other.example' })],
  ['remove the audience', edit({ audience: null })],
  ['turn refresh off', edit({ refreshEnabled: false })],
  ['disable the app', ({ app }) => apps().setDisabled(app.clientId, true, ACTOR)],
];

describe('an edit that takes something away', () => {
  it.each(NARROWING)("%s revokes the app's refresh tokens", async (_, change) => {
    const [scene, other] = [await newSignIn(), await newSignIn()];
    const { refresh_token } = await firstTokens(server, scene);
    const kept = await firstTokens(server, other);
    await firstTokens(server, scene);
    await change(scene);
    expect(await familiesOf(scene)).toEqual({ all: 2, revoked: 2 });
    // As it was before: what was revoked stays revoked.
    await editApp(apps(), scene.app.clientId, scene.input);
    await apps().setDisabled(scene.app.clientId, false, ACTOR);
    const { body } = await refresh(server, scene, refresh_token).expect(400);
    expect(body.error).toBe('invalid_grant');
    await refresh(server, other, kept.refresh_token).expect(200);
  });

  it('an audience for an app that had none revokes them too', async () => {
    const scene = await newScene(server);
    await firstTokens(server, scene);
    await edit({ audience: 'https://api.example' })(scene);
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
  });
});

describe('any other edit', () => {
  it.each<[string, Change]>([
    ['rename', edit({ name: 'Renamed' })],
    ['add a scope', edit({ extraScopes: ['new', 'notes:write', 'notes:read'] })],
    [
      'add a redirect URI',
      ({ app, input }) =>
        editApp(apps(), app.clientId, {
          ...input,
          redirectUris: [...input.redirectUris, 'https://app.example/other'],
        }),
    ],
    ['replace the redirect URI', edit({ redirectUris: ['https://app.example/other'] })],
    ['add a post-logout URI', edit({ postLogoutRedirectUris: ['https://app.example/bye'] })],
    ['enable the app', ({ app }) => apps().setDisabled(app.clientId, false, ACTOR)],
  ])('%s keeps them', async (_, change) => {
    const scene = await newSignIn();
    const { refresh_token } = await firstTokens(server, scene);
    await change(scene);
    await refresh(server, scene, refresh_token).expect(200);
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 0 });
  });

  it('a new secret keeps them', async () => {
    const scene = await newSignIn();
    const { refresh_token } = await firstTokens(server, scene);
    const secret = await apps().regenerateSecret(scene.app.clientId, ACTOR);
    await refresh(server, { ...scene, secret }, refresh_token).expect(200);
  });
});

describe('a refresh at the same time', () => {
  async function expectDead(scene: Scene, token: string) {
    await editApp(apps(), scene.app.clientId, scene.input);
    await apps().setDisabled(scene.app.clientId, false, ACTOR);
    const { body } = await refresh(server, scene, token).expect(400);
    expect(body.error).toBe('invalid_grant');
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
  }

  // The app was read before the edit, so all of these go on with what it was.
  it.each(NARROWING)('%s stops it before the look at the token', async (_, change) => {
    const scene = await newSignIn();
    const { refresh_token } = await firstTokens(server, scene);
    const find = store().find.bind(store());
    vi.spyOn(store(), 'find').mockImplementationOnce(async (...args) => {
      await change(scene);
      return find(...args);
    });
    const { body } = await refresh(server, scene, refresh_token).expect(400);
    expect(body.error).toBe('invalid_grant');
    await expectDead(scene, refresh_token);
  });

  it.each(NARROWING)('%s stops it between the look and the use', async (_, change) => {
    const scene = await newSignIn();
    const { refresh_token } = await firstTokens(server, scene);
    const consume = store().consume.bind(store());
    vi.spyOn(store(), 'consume').mockImplementationOnce(async (...args) => {
      await change(scene);
      return consume(...args);
    });
    const { body } = await refresh(server, scene, refresh_token).expect(400);
    expect(body.error).toBe('invalid_grant');
    await expectDead(scene, refresh_token);
  });

  // The new token is stored and the old one is used: the refresh gets its answer.
  it.each(NARROWING)('%s leaves nothing behind after the use', async (_, change) => {
    const scene = await newSignIn();
    const { refresh_token } = await firstTokens(server, scene);
    const consume = store().consume.bind(store());
    vi.spyOn(store(), 'consume').mockImplementationOnce(async (...args) => {
      const result = await consume(...args);
      await change(scene);
      return result;
    });
    const { body } = await refresh(server, scene, refresh_token).expect(200);
    await expectDead(scene, body.refresh_token);
  });

  it.each(NARROWING)(
    '%s reaches the token of a refresh that it had to wait for',
    async (_, change) => {
      const scene = await newSignIn();
      const { refresh_token } = await firstTokens(server, scene);
      // As an exchange does before it gives its tokens away.
      const holder = await server.pool.connect();
      try {
        await holder.query('BEGIN');
        await holder.query('SELECT FROM apps WHERE client_id = $1 FOR SHARE', [scene.app.clientId]);
        const changed = change(scene);
        await untilBlockedBy(server.pool, holder);
        const { body } = await refresh(server, scene, refresh_token).expect(200);
        await holder.query('COMMIT');
        await changed;
        await expectDead(scene, body.refresh_token);
      } finally {
        holder.release(true);
      }
    },
  );

  it.each(NARROWING)(
    '%s, not committed yet, still ends what a refresh gives',
    async (_, change) => {
      const scene = await newSignIn();
      const { refresh_token } = await firstTokens(server, scene);
      const revoke = store().revokeByClient.bind(store());
      const refreshed = Promise.withResolvers<string>();
      vi.spyOn(store(), 'revokeByClient').mockImplementationOnce(async (...args) => {
        await revoke(...args);
        const { body } = await refresh(server, scene, refresh_token).expect(200);
        refreshed.resolve(body.refresh_token);
      });
      await change(scene);
      await expectDead(scene, await refreshed.promise);
    },
  );
});

describe('a logout at the same time', () => {
  /** A scene with a refresh token and an unused code: both transactions want both. */
  async function contested() {
    const scene = await newSignIn();
    await firstTokens(server, scene);
    await newCode(server, scene);
    return scene;
  }
  const codesOf = async ({ app }: Scene) =>
    (
      await server.pool.query(
        'SELECT FROM authorization_codes WHERE client_id = $1 AND used_at IS NULL',
        [app.clientId],
      )
    ).rowCount;

  it.each(NARROWING)('%s waits for it without holding what it needs', async (_, change) => {
    const scene = await contested();
    const revoke = store().revokeBySid.bind(store());
    let changed: Promise<unknown> | undefined;
    vi.spyOn(store(), 'revokeBySid').mockImplementationOnce(async (sid, db) => {
      await revoke(sid, db);
      changed = change(scene);
      await untilBlockedBy(server.pool, db as PoolClient);
    });
    await server.app.get(SsoService).end(scene.cookieValue);
    await changed;
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
    expect(await codesOf(scene)).toBe(0);
  });

  it.each(NARROWING)('waits for: %s', async (_, change) => {
    const scene = await contested();
    const revoke = store().revokeByClient.bind(store());
    let ended: Promise<unknown> | undefined;
    vi.spyOn(store(), 'revokeByClient').mockImplementationOnce(async (id, db) => {
      await revoke(id, db);
      ended = server.app.get(SsoService).end(scene.cookieValue);
      await untilBlockedBy(server.pool, db as PoolClient);
    });
    await change(scene);
    await ended;
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
    expect(await codesOf(scene)).toBe(0);
  });
});

describe('when the revocation fails', () => {
  it.each(NARROWING)('%s changes nothing', async (_, change) => {
    vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const scene = await newSignIn();
    const { refresh_token } = await firstTokens(server, scene);
    vi.spyOn(store(), 'revokeByClient').mockRejectedValueOnce(new Error('database gone'));
    await expect(change(scene)).rejects.toThrow('database gone');
    expect(await apps().existing(scene.app.clientId)).toEqual(scene.app);
    await refresh(server, scene, refresh_token).expect(200);
  });
});
