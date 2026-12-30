import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startServer, type TestServer } from '../../test/harness.js';
import { firstTokens, newScene, partsOf, refresh, type Scene } from '../../test/token-client.js';

const MIGRATION = join(import.meta.dirname, '../../migrations/002_sessions_of_alpha_6.sql');

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
});
afterAll(() => server.close());

const sessionOf = async ({ app }: Scene): Promise<unknown> =>
  (
    await server.pool.query(
      'SELECT session FROM refresh_tokens WHERE client_id = $1 AND consumed_at IS NULL',
      [app.clientId],
    )
  ).rows[0].session;

/** Stores the open session of the app as `author` did with 1.0.0-alpha.3 of the library. */
const asBefore = ({ app, grant }: Scene) =>
  server.pool.query(
    'UPDATE refresh_tokens SET session = $2 WHERE client_id = $1 AND consumed_at IS NULL',
    [
      app.clientId,
      JSON.stringify({
        subject: grant.userId,
        amr: grant.amr,
        authTimeSec: Math.floor(grant.authTimeMs / 1000),
        scope: grant.scope.join(' '),
        claims: { client_id: app.clientId, sid: grant.sid },
      }),
    ],
  );

const migrateSessions = async () => server.pool.query(await readFile(MIGRATION, 'utf8'));

describe('migration 002', () => {
  it.each([
    ['an app with an API', 'https://api.example'],
    ['an app without one', null],
  ])('keeps the session of %s', async (_, audience) => {
    const scene = await newScene(server, { audience });
    const { access_token, refresh_token } = await firstTokens(server, scene);
    const session = await sessionOf(scene);
    await asBefore(scene);
    expect(await sessionOf(scene)).not.toEqual(session);

    await migrateSessions();
    expect(await sessionOf(scene)).toEqual(session);

    const { body } = await refresh(server, scene, refresh_token).expect(200);
    expect(partsOf(body.access_token).claims).toEqual({
      ...partsOf(access_token).claims,
      iat: expect.any(Number),
      exp: expect.any(Number),
      jti: expect.any(String),
    });
  });

  it('leaves used tokens alone: they still end their session', async () => {
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    const { body } = await refresh(server, scene, refresh_token).expect(200);
    await asBefore(scene);
    await migrateSessions();
    await refresh(server, scene, refresh_token).expect(400);
    await refresh(server, scene, body.refresh_token).expect(400);
  });
});
