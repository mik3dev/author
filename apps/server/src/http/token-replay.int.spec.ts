import { Logger } from '@nestjs/common';
import type { PoolClient } from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { ACTOR, editApp, type ParamChanges } from '../../test/apps.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { loginUntilWaitedFor, untilBlockedBy } from '../../test/locks.js';
import { captureWarnings } from '../../test/logs.js';
import {
  exchange,
  newCode,
  newScene,
  partsOf,
  refreshFamiliesOf,
  type Scene,
} from '../../test/token-client.js';
import { AppsService } from '../apps/apps.service.js';
import { AuditLog } from '../audit/audit-log.js';
import { prune } from '../db/prune.js';
import { newOpaque } from '../opaque.js';
import { type KeptSession, SsoService } from '../sso/sso.service.js';
import { CodeStore } from '../tokens/code-store.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import { PgTokenRevocationStore } from '../tokens/pg-token-revocation.store.js';
import { type IssuedTokens, TokenIssuer } from '../tokens/token-issuer.js';
import { UsersRepository } from '../users/users.repository.js';

let server: TestServer;
beforeAll(async () => {
  server = await startServer({ accessSec: 3600 }); // longer than any grace of the pruning
});
afterAll(() => server.close());
beforeEach(async () => {
  await server.app.get(AuditLog).settled(); // the warnings of the test before
});
afterEach(() => {
  vi.restoreAllMocks();
});

const jtiOf = (accessToken: string) => String(partsOf(accessToken).claims.jti);
const isRevoked = (jti: string) =>
  server.app.get(PgTokenRevocationStore).isRevoked(jti, Date.now());
const familiesOf = (scene: Scene) => refreshFamiliesOf(server, scene);
/** The replays that were logged, from now on. */
const watchReplays = () => captureWarnings(server, 'code.replayed');
const replayOf = ({ grant }: Scene) => ({
  event: 'code.replayed',
  reason: 'replayed',
  userId: grant.userId,
  clientId: grant.clientId,
});

describe('a used code', () => {
  it.each([true, false])(
    'revokes the tokens when a used code comes back in a valid request (refresh: %s)',
    async refreshEnabled => {
      const replays = watchReplays();
      const scene = await newScene(server, { refreshEnabled });
      const code = await newCode(server, scene);
      const { body } = await exchange(server, scene, code).expect(200);
      const families = refreshEnabled ? 1 : 0;
      expect(await isRevoked(jtiOf(body.access_token))).toBe(false);
      expect(await familiesOf(scene)).toEqual({ all: families, revoked: 0 });
      const res = await exchange(server, scene, code).expect(400);
      expect(res.body.error).toBe('invalid_grant');
      expect(await isRevoked(jtiOf(body.access_token))).toBe(true);
      expect(await familiesOf(scene)).toEqual({ all: families, revoked: families });
      expect(await replays()).toEqual([replayOf(scene)]);
    },
  );

  it('revokes nothing when a used code comes back with a wrong verifier', async () => {
    const replays = watchReplays();
    const scene = await newScene(server);
    const code = await newCode(server, scene);
    const { body } = await exchange(server, scene, code).expect(200);
    const other = await newScene(server);
    const attempts: ParamChanges[] = [
      { code_verifier: 'x'.repeat(43) },
      { redirect_uri: 'https://app.example/other' },
      { client_id: other.app.clientId, client_secret: other.secret! },
    ];
    for (const changes of attempts) {
      const res = await exchange(server, scene, code, changes).expect(400);
      expect(res.body.error).toBe('invalid_grant');
    }
    expect(await isRevoked(jtiOf(body.access_token))).toBe(false);
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 0 });
    expect(await replays()).toEqual([]);
  });

  // What REFRESH_MAX_SEC says now is not what it said when the tokens were issued.
  it.each([
    ['access token', false, 1800, 60],
    ['refresh token', true, 7200, 1],
  ])('still revokes a live %s after a pruning', async (_, refreshEnabled, later, refreshMaxSec) => {
    watchReplays();
    const scene = await newScene(server, { refreshEnabled });
    const code = await newCode(server, scene);
    const { body } = await exchange(server, scene, code).expect(200);
    await prune(server.pool, Date.now() + later * 1000, refreshMaxSec);
    await exchange(server, scene, code).expect(400);
    expect(await isRevoked(jtiOf(body.access_token))).toBe(true);
    const families = refreshEnabled ? 1 : 0;
    expect(await familiesOf(scene)).toEqual({ all: families, revoked: families });
  });

  it('is not pruned in the middle of its exchange', async () => {
    const scene = await newScene(server);
    const code = await newCode(server, scene);
    const codes = server.app.get(CodeStore);
    const link = codes.linkTokens.bind(codes);
    vi.spyOn(codes, 'linkTokens').mockImplementationOnce(async (...args) => {
      await prune(server.pool, Date.now() + 2 * 60_000, 1);
      return link(...args);
    });
    await exchange(server, scene, code).expect(200);
  });

  it('gives tokens to one of 10 concurrent valid exchanges, and they end up revoked', async () => {
    watchReplays();
    const scene = await newScene(server);
    const code = await newCode(server, scene);
    const codes = server.app.get(CodeStore);
    const { consume, linkTokens } = {
      consume: codes.consume.bind(codes),
      linkTokens: codes.linkTokens.bind(codes),
    };
    // The others use the code only once the first one has linked its tokens.
    const linked = Promise.withResolvers<void>();
    let first = true;
    vi.spyOn(codes, 'consume').mockImplementation(async value => {
      if (first) first = false;
      else await linked.promise;
      return consume(value);
    });
    vi.spyOn(codes, 'linkTokens').mockImplementation(async (...args) => {
      const result = await linkTokens(...args);
      linked.resolve();
      return result;
    });
    const all = await Promise.all(
      Array.from({ length: 10 }, async () => exchange(server, scene, code)),
    );
    const winners = all.filter(({ status }) => status === 200);
    expect(winners).toHaveLength(1);
    expect(all.filter(({ body }) => body.error === 'invalid_grant')).toHaveLength(9);
    expect(await isRevoked(jtiOf(winners[0]!.body.access_token))).toBe(true);
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
  });

  it('gives at most one of 10 exchanges tokens in any order, and leaves none alive', async () => {
    watchReplays();
    const issue = vi.spyOn(server.app.get(TokenIssuer), 'issueForUser');
    for (let round = 0; round < 5; round++) {
      issue.mockClear();
      const scene = await newScene(server);
      const code = await newCode(server, scene);
      const all = await Promise.all(
        Array.from({ length: 10 }, async () => (await exchange(server, scene, code)).status),
      );
      expect(all.filter(status => status === 200).length).toBeLessThanOrEqual(1);
      expect(all.filter(status => status !== 200 && status !== 400)).toEqual([]);
      expect(issue).toHaveBeenCalledOnce();
      const issued = (await issue.mock.results[0]!.value) as IssuedTokens;
      expect(await isRevoked(issued.jti)).toBe(true);
      expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
    }
  });

  it('revokes the tokens that were being issued when it came back', async () => {
    const replays = watchReplays();
    const scene = await newScene(server);
    const code = await newCode(server, scene);
    const issuer = server.app.get(TokenIssuer);
    const issueForUser = issuer.issueForUser.bind(issuer);
    const issue = vi.spyOn(issuer, 'issueForUser').mockImplementationOnce(async (...args) => {
      await exchange(server, scene, code).expect(400);
      return issueForUser(...args);
    });
    const res = await exchange(server, scene, code).expect(400);
    expect(res.body.error).toBe('invalid_grant');
    const { jti } = (await issue.mock.results[0]!.value) as IssuedTokens;
    expect(await isRevoked(jti)).toBe(true);
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
    expect(await replays()).toEqual([replayOf(scene), replayOf(scene)]);
  });
});

type Change = (scene: Scene) => Promise<unknown>;

describe('a change that lands while the code is being exchanged', () => {
  const apps = () => server.app.get(AppsService);
  const users = () => server.app.get(UsersRepository);
  const endAll =
    ({ userId }: Scene['grant'], kept?: KeptSession) =>
    (client: PoolClient) =>
      server.app.get(SsoService).endAllForUser(userId, client, kept);
  const edit =
    (changes: Partial<Scene['input']>): Change =>
    ({ app, input }) =>
      editApp(apps(), app.clientId, { ...input, ...changes });
  const CHANGES: [string, Change][] = [
    ['a logout', ({ cookieValue }) => server.app.get(SsoService).end(cookieValue)],
    ['a disabled user', ({ grant }) => users().setDisabled(grant.userId, true, endAll(grant))],
    // 'hash': what `newScene` stores as the user's password.
    [
      'a password reset',
      ({ grant }) => users().resetPassword(grant.userId, 'hash', 'temporary', endAll(grant)),
    ],
    [
      "a reset of one's own password",
      ({ grant, cookieValue }) => {
        const kept = { sid: grant.sid, cookieValue, newCookieValue: newOpaque() };
        return users().resetPassword(grant.userId, 'hash', 'temporary', endAll(grant, kept));
      },
    ],
    ['a disabled app', ({ app }) => apps().setDisabled(app.clientId, true, ACTOR)],
    ['a deleted app', ({ app }) => apps().delete(app.clientId, ACTOR)],
    [
      'a deleted code',
      ({ app }) =>
        server.pool.query('DELETE FROM authorization_codes WHERE client_id = $1', [app.clientId]),
    ],
    ['another redirect URI', edit({ redirectUris: ['https://app.example/other'] })],
    ['another audience', edit({ audience: 'https://other.example' })],
    ['a removed scope', edit({ extraScopes: [] })],
    ['refresh tokens turned off', edit({ refreshEnabled: false })],
  ];
  const newExchange = () =>
    newScene(
      server,
      { audience: 'https://api.example', extraScopes: ['notes:read'] },
      { scope: ['openid', 'notes:read'] },
    );

  async function expectNothingAlive(scene: Scene, issued: Promise<IssuedTokens>) {
    const { jti } = await issued;
    expect(await isRevoked(jti)).toBe(true);
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 1 });
  }

  // Between `consume` and the save, the change finds no refresh token to revoke.
  it.each(CHANGES)('%s before the save leaves no token alive', async (_, change) => {
    const scene = await newExchange();
    const code = await newCode(server, scene);
    const codes = server.app.get(CodeStore);
    const consume = codes.consume.bind(codes);
    vi.spyOn(codes, 'consume').mockImplementationOnce(async value => {
      const result = await consume(value);
      expect(await familiesOf(scene)).toEqual({ all: 0, revoked: 0 });
      await change(scene);
      return result;
    });
    const issue = vi.spyOn(server.app.get(TokenIssuer), 'issueForUser');
    const replays = watchReplays();
    const res = await exchange(server, scene, code).expect(400);
    expect(res.body.error).toBe('invalid_grant');
    await expectNothingAlive(scene, issue.mock.results[0]!.value as Promise<IssuedTokens>);
    expect(await replays()).toEqual([]);
  });

  it.each(CHANGES)('%s after the save leaves no token alive', async (_, change) => {
    const scene = await newExchange();
    const code = await newCode(server, scene);
    const store = server.app.get(PgRefreshTokenStore);
    const save = store.save.bind(store);
    vi.spyOn(store, 'save').mockImplementationOnce(async record => {
      await save(record);
      await change(scene);
    });
    const issue = vi.spyOn(server.app.get(TokenIssuer), 'issueForUser');
    const replays = watchReplays();
    const res = await exchange(server, scene, code).expect(400);
    expect(res.body.error).toBe('invalid_grant');
    await expectNothingAlive(scene, issue.mock.results[0]!.value as Promise<IssuedTokens>);
    expect(await replays()).toEqual([]);
  });

  describe('and holds the session', () => {
    /** Runs `during` while an exchange, in `waiting`, waits for a logout that has not ended yet. */
    async function whileWaiting(
      during: (logout: PoolClient, waiting: number[]) => Promise<unknown>,
    ) {
      const scene = await newExchange();
      const code = await newCode(server, scene);
      const issue = vi.spyOn(server.app.get(TokenIssuer), 'issueForUser');
      const logout = await server.pool.connect();
      try {
        await logout.query('BEGIN');
        await logout.query('DELETE FROM sso_sessions WHERE sid = $1', [scene.grant.sid]);
        const answer = exchange(server, scene, code).then(res => res);
        await during(logout, await untilBlockedBy(server.pool, logout));
        const issued = issue.mock.results[0]!.value as Promise<IssuedTokens>;
        return { scene, code, issued, answer: await answer };
      } finally {
        logout.release(true);
      }
    }

    it('makes the exchange wait, and then gives nothing', async () => {
      const { scene, issued, answer } = await whileWaiting(logout => logout.query('COMMIT'));
      expect(answer.status).toBe(400);
      expect(answer.body.error).toBe('invalid_grant');
      await expectNothingAlive(scene, issued);
    });

    it('answers a plain 500 when the connection is lost meanwhile', async () => {
      vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
      watchReplays();
      const { scene, code, answer } = await whileWaiting((logout, waiting) =>
        logout.query('SELECT pg_terminate_backend(pid) FROM unnest($1::int[]) AS pid', [waiting]),
      );
      expect(answer.status).toBe(500);
      expect(answer.body).toEqual({ error: 'server_error' });
      expect((await exchange(server, scene, code)).body.error).toBe('invalid_grant');
    });
  });

  it.each<[string, Change]>([
    ['a new name', edit({ name: 'Renamed' })],
    ['one more scope', edit({ extraScopes: ['notes:read', 'notes:write'] })],
    [
      'a new login of the same user',
      ({ grant, cookieValue }) =>
        server.app
          .get(SsoService)
          .start(grant.userId, { passwordHash: 'hash', previous: cookieValue }),
    ],
  ])('%s does not matter', async (_, change) => {
    const scene = await newExchange();
    const code = await newCode(server, scene);
    const codes = server.app.get(CodeStore);
    const consume = codes.consume.bind(codes);
    vi.spyOn(codes, 'consume').mockImplementationOnce(async value => {
      const result = await consume(value);
      await change(scene);
      return result;
    });
    await exchange(server, scene, code).expect(200);
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 0 });
  });

  // The login writes over the row that the exchange waits for, and keeps its `sid`.
  it('gives tokens when the same user is just signing in again', async () => {
    const scene = await newExchange();
    const code = await newCode(server, scene);
    const login = await loginUntilWaitedFor(server.app.get(SsoService), server.pool, {
      userId: scene.grant.userId,
      previous: scene.cookieValue,
    });
    const [answer, { session }] = await Promise.all([exchange(server, scene, code), login.done]);
    expect(session.sid).toBe(scene.grant.sid);
    expect(answer.status).toBe(200);
    expect(await familiesOf(scene)).toEqual({ all: 1, revoked: 0 });
  });

  it('leaves no refresh token behind when it races a logout', async () => {
    for (let round = 0; round < 10; round++) {
      const scene = await newExchange();
      const code = await newCode(server, scene);
      const [answer] = await Promise.all([
        exchange(server, scene, code),
        server.app.get(SsoService).end(scene.cookieValue),
      ]);
      const { all, revoked } = await familiesOf(scene);
      expect(revoked).toBe(all);
      if (answer.status === 400) expect(answer.body.error).toBe('invalid_grant');
      else expect(answer.status).toBe(200);
    }
  });

  it('does not run out of connections in a burst', async () => {
    const scenes = await Promise.all(Array.from({ length: 40 }, () => newExchange()));
    const ready = await Promise.all(
      scenes.map(async scene => ({ scene, code: await newCode(server, scene) })),
    );
    const answers = await Promise.all(
      ready.map(async ({ scene, code }) => (await exchange(server, scene, code)).status),
    );
    expect(answers).toEqual(answers.map(() => 200));
  });
});
