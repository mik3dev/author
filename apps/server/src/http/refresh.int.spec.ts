import { Logger } from '@nestjs/common';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ParamChanges } from '../../test/apps.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureWarnings } from '../../test/logs.js';
import {
  firstTokens,
  newScene,
  partsOf,
  refresh,
  refreshFamiliesOf,
  type Scene,
} from '../../test/token-client.js';
import { AuditLog } from '../audit/audit-log.js';
import { prune } from '../db/prune.js';
import { newOpaque, sha256Hex } from '../opaque.js';
import { SsoService } from '../sso/sso.service.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';

const API = 'https://api.example';
const DAY_MS = 24 * 60 * 60_000;

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
});
afterAll(() => server.close());
beforeEach(async () => {
  await server.app.get(AuditLog).settled(); // the warnings of the test before
  vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => {}); // the library's, on reuse
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const familiesOf = (scene: Scene) => refreshFamiliesOf(server, scene);
const errorOf = async (scene: Scene, token: string, changes?: ParamChanges) => {
  const { status, body } = await refresh(server, scene, token, changes);
  return status === 400 ? body.error : status;
};
/** Without what an edit in the console would revoke. */
const setRefreshEnabled = ({ app }: Scene, enabled: boolean) =>
  server.pool.query('UPDATE apps SET refresh_enabled = $2 WHERE client_id = $1', [
    app.clientId,
    enabled,
  ]);

describe('a refresh', () => {
  it('rotates, returns no id_token, and states the scope', async () => {
    const scene = await newScene(server, { audience: API });
    const first = await firstTokens(server, scene);
    const res = await refresh(server, scene, first.refresh_token).expect(200);
    expect(res.body).toEqual({
      access_token: expect.any(String),
      token_type: 'Bearer',
      expires_in: 300,
      scope: 'openid profile',
      refresh_token: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
    });
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.body.refresh_token).not.toBe(first.refresh_token);
    const [before, after] = [first, res.body].map(body => partsOf(body.access_token).claims);
    expect(after).toEqual({
      ...before,
      iat: expect.any(Number),
      exp: expect.any(Number),
      jti: expect.any(String),
    });
    expect(after).toMatchObject({ aud: API, client_id: scene.app.clientId, scope: res.body.scope });
    expect(after!.jti).not.toBe(before!.jti);
    await refresh(server, scene, res.body.refresh_token).expect(200);
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 0 });
  });

  it('works for a public app, for the issuer as audience, and after the session expired', async () => {
    const scene = await newScene(server, { type: 'public' });
    const { refresh_token } = await firstTokens(server, scene);
    await server.pool.query('DELETE FROM sso_sessions WHERE sid = $1', [scene.grant.sid]);
    const { body } = await refresh(server, scene, refresh_token).expect(200);
    expect(partsOf(body.access_token).claims.aud).toBe(server.url);
  });

  it('refuses a wider scope without consuming, and ignores a narrower one', async () => {
    const scene = await newScene(
      server,
      { extraScopes: ['notes:read', 'notes:write'] },
      { scope: ['openid', 'notes:read'] },
    );
    const { refresh_token } = await firstTokens(server, scene);
    for (const scope of ['openid notes:write', 'openid notes:read nope', 'email']) {
      expect(await errorOf(scene, refresh_token, { scope }), scope).toBe('invalid_scope');
    }
    const narrower = await refresh(server, scene, refresh_token, { scope: 'notes:read' });
    expect(narrower.body.scope).toBe('openid notes:read');
    expect(partsOf(narrower.body.access_token).claims.scope).toBe('openid notes:read');
    const next = narrower.body.refresh_token;
    const { body } = await refresh(server, scene, next, { scope: '' }).expect(200);
    expect(body.scope).toBe('openid notes:read');
  });

  it('stops at 30 days in total', async () => {
    const scene = await newScene(server);
    const start = Date.now();
    let { refresh_token: token } = await firstTokens(server, scene);
    const at = async (days: number) => {
      vi.useFakeTimers({ toFake: ['Date'], now: start + days * DAY_MS });
      const { status, body } = await refresh(server, scene, token);
      token = body.refresh_token ?? token;
      return status === 200 ? 'ok' : body.error;
    };
    for (const days of [6, 12, 18, 24, 29.9]) expect(await at(days), `day ${days}`).toBe('ok');
    expect(await at(30)).toBe('invalid_grant');
  });

  it('stops after 7 days without one', async () => {
    const scene = await newScene(server);
    const reuses = captureWarnings(server, 'refresh.reused');
    const [one, two] = [await firstTokens(server, scene), await firstTokens(server, scene)];
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 6.9 * DAY_MS });
    await refresh(server, scene, one.refresh_token).expect(200);
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 0.2 * DAY_MS });
    expect(await errorOf(scene, two.refresh_token)).toBe('invalid_grant');
    // Late, but not a replay: nobody used it before.
    expect(await reuses()).toEqual([]);
    expect(await familiesOf(scene)).toEqual({ all: 2, revoked: 0 });
  });
});

describe('a refresh that is not good', () => {
  it('does not consume a token presented by another client', async () => {
    const [scene, other] = [await newScene(server), await newScene(server)];
    const { refresh_token } = await firstTokens(server, scene);
    expect(await errorOf(other, refresh_token)).toBe('invalid_grant');
    await refresh(server, scene, refresh_token).expect(200);
    // Nor can another client end the session with a token that was used.
    expect(await errorOf(other, refresh_token)).toBe('invalid_grant');
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 0 });
  });

  it('checks the client, the grant, the parameters and the scope, and consumes nothing', async () => {
    const scene = await newScene(server, { audience: API });
    const { refresh_token } = await firstTokens(server, scene);
    // Each one also has every mistake that is checked later.
    const scope = { scope: 'wider' };
    const target = { ...scope, resource: 'https://other.example' };
    const missing = { ...target, refresh_token: null };
    const secret = { ...missing, client_secret: 'wrong' };
    const refused: [ParamChanges, string | number][] = [
      [{ ...secret, extra: ['1', '2'] }, 'invalid_request'],
      [secret, 401],
      [missing, 'invalid_request'],
      [target, 'invalid_target'],
      [{ ...scope, refresh_token: newOpaque() }, 'invalid_grant'],
      [scope, 'invalid_scope'],
      [{ refresh_token: '' }, 'invalid_request'],
      [{ resource: [API, API] }, 'invalid_request'],
    ];
    for (const [changes, error] of refused) {
      expect(await errorOf(scene, refresh_token, changes), JSON.stringify(changes)).toBe(error);
    }
    await refresh(server, scene, refresh_token, { resource: API }).expect(200);
  });

  it('refuses this grant to a service app', async () => {
    const scene = await newScene(server, { type: 'service', redirectUris: [], audience: API });
    expect(await errorOf(scene, 'x', { refresh_token: null })).toBe('unauthorized_client');
  });

  it('refuses an app without refresh tokens, and consumes nothing', async () => {
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    await setRefreshEnabled(scene, false);
    expect(await errorOf(scene, refresh_token)).toBe('invalid_grant');
    await setRefreshEnabled(scene, true);
    await refresh(server, scene, refresh_token).expect(200);
  });

  it('says the same of every token that it does not accept', async () => {
    const scene = await newScene(server);
    const [used, foreign, ended, old] = await Promise.all(
      Array.from({ length: 4 }, async () => (await firstTokens(server, scene)).refresh_token),
    );
    await refresh(server, scene, used!).expect(200);
    await server.pool.query(
      `INSERT INTO revoked_families (family_id, revoked_at)
       SELECT family_id, 1 FROM refresh_tokens WHERE token_hash = $1`,
      [sha256Hex(ended!)],
    );
    const answers = [
      await refresh(server, scene, newOpaque()),
      await refresh(server, scene, '\u0000'),
      await refresh(server, scene, used!),
      await refresh(server, await newScene(server), foreign!),
      await refresh(server, scene, ended!),
    ];
    await setRefreshEnabled(scene, false);
    answers.push(await refresh(server, scene, old!));
    await setRefreshEnabled(scene, true);
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 8 * DAY_MS });
    answers.push(await refresh(server, scene, old!));
    for (const { status, body } of answers) {
      expect(status).toBe(400);
      expect(body).toEqual({ error: 'invalid_grant', error_description: expect.any(String) });
    }
    expect(new Set(answers.map(({ body }) => body.error_description)).size).toBe(1);
  });
});

describe('a refresh token that comes back', () => {
  it.each([
    ['', {}],
    [', also with a scope that nobody granted', { scope: 'wider' }],
  ])('revokes the family on reuse%s', async (_, changes: ParamChanges) => {
    const reuses = captureWarnings(server, 'refresh.reused');
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    const { body } = await refresh(server, scene, refresh_token).expect(200);
    expect(await reuses()).toEqual([]);
    expect(await errorOf(scene, refresh_token, changes)).toBe('invalid_grant');
    expect(await reuses()).toEqual([
      {
        event: 'refresh.reused',
        reason: 'reused',
        userId: scene.grant.userId,
        clientId: scene.app.clientId,
      },
    ]);
    expect(await errorOf(scene, body.refresh_token)).toBe('invalid_grant');
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
  });

  // The app is opened less than once a week, and a thief has used its token meanwhile.
  it('revokes the family also when it had expired, and the old rows were pruned', async () => {
    const reuses = captureWarnings(server, 'refresh.reused');
    const scene = await newScene(server);
    const start = Date.now();
    const { refresh_token: stolen } = await firstTokens(server, scene);
    let last = stolen;
    for (const days of [1, 7.5, 14, 20]) {
      vi.useFakeTimers({ toFake: ['Date'], now: start + days * DAY_MS });
      last = (await refresh(server, scene, last).expect(200)).body.refresh_token;
    }
    await prune(server.pool, Date.now(), 30 * 24 * 60 * 60);
    expect(await errorOf(scene, stolen)).toBe('invalid_grant');
    expect(await reuses()).toEqual([
      {
        event: 'refresh.reused',
        reason: 'reused',
        userId: scene.grant.userId,
        clientId: scene.app.clientId,
      },
    ]);
    expect(await errorOf(scene, last)).toBe('invalid_grant');
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
  });

  // The winner loses too: the other nine are replays, and nobody can tell which one is the thief.
  it('lets exactly one of 10 concurrent refreshes win, and its new token is dead', async () => {
    const reuses = captureWarnings(server, 'refresh.reused');
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    const all = await Promise.all(
      Array.from({ length: 10 }, async () => refresh(server, scene, refresh_token)),
    );
    const winners = all.filter(({ status }) => status === 200);
    expect(winners).toHaveLength(1);
    expect(all.filter(({ body }) => body.error === 'invalid_grant')).toHaveLength(9);
    expect((await reuses()).length).toBeGreaterThanOrEqual(1);
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
    expect(await errorOf(scene, winners[0]!.body.refresh_token)).toBe('invalid_grant');
  });
});

describe('a refresh and a logout at the same time', () => {
  it('leaves no refresh token behind, whichever comes first', async () => {
    captureWarnings(server, 'refresh.reused');
    for (let round = 0; round < 10; round++) {
      const scene = await newScene(server);
      const { refresh_token } = await firstTokens(server, scene);
      const [answer] = await Promise.all([
        refresh(server, scene, refresh_token),
        server.app.get(SsoService).end(scene.cookieValue),
      ]);
      const last = answer.status === 200 ? answer.body.refresh_token : refresh_token;
      expect(await errorOf(scene, last)).toBe('invalid_grant');
      expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
    }
  });
});

describe('a failure of ours', () => {
  it('is a 500 and not invalid_grant, and the token is still good', async () => {
    const logged = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    const store = server.app.get(PgRefreshTokenStore);
    for (const method of ['find', 'save', 'consume'] as const) {
      vi.spyOn(store, method).mockRejectedValueOnce(new Error('database gone'));
      const { status, body } = await refresh(server, scene, refresh_token);
      expect(status).toBe(500);
      expect(body).toEqual({ error: 'server_error' });
    }
    expect(logged).toHaveBeenCalledTimes(3);
    await refresh(server, scene, refresh_token).expect(200);
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 0 });
  });

  it('leaves no token in the logs, and neither does a replay', async () => {
    const methods = ['log', 'warn', 'error', 'debug', 'verbose'] as const;
    const spies = methods.map(name =>
      vi.spyOn(Logger.prototype, name).mockImplementation(() => {}),
    );
    const scene = await newScene(server);
    const first = await firstTokens(server, scene);
    const { body } = await refresh(server, scene, first.refresh_token).expect(200);
    const store = server.app.get(PgRefreshTokenStore);
    vi.spyOn(store, 'save').mockRejectedValueOnce(new Error('gone'));
    await refresh(server, scene, body.refresh_token).expect(500);
    await refresh(server, scene, first.refresh_token).expect(400);
    await server.app.get(AuditLog).settled();
    const logged = JSON.stringify(spies.flatMap(spy => spy.mock.calls));
    expect(logged).toContain('refresh.reused');
    expect(logged).toContain('gone');
    const secrets = [first.access_token, first.refresh_token, body.access_token, scene.secret!];
    for (const secret of [...secrets, body.refresh_token]) expect(logged).not.toContain(secret);
  });

  // An edit in the console ends the sessions. This is for one made in the database.
  it('gives no token for an audience that the app does not have any more', async () => {
    const scene = await newScene(server, { audience: 'https://old.example' });
    const { refresh_token } = await firstTokens(server, scene);
    const setAudience = (audience: string) =>
      server.pool.query('UPDATE apps SET audience = $2 WHERE client_id = $1', [
        scene.app.clientId,
        audience,
      ]);
    await setAudience('https://new.example');
    const { body } = await refresh(server, scene, refresh_token).expect(400);
    expect(body.error).toBe('invalid_grant');
    await setAudience('https://old.example');
    await refresh(server, scene, refresh_token).expect(200); // it was not used up
  });
});
