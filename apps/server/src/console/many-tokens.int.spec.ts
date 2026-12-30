import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type Account, addAccount, type Browser, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { firstTokens, newCode, newScene, refresh, type Scene } from '../../test/token-client.js';

/** What every login of a user or an app leaves, and what taking it back does to the table. */
const TAKEN_BACK = [
  ['sso_sessions', 'DELETE'],
  ['authorization_codes', 'DELETE'],
  ['revoked_families', 'INSERT'],
] as const;

let server: TestServer;
let ada: Account;
let admin: Browser;
beforeAll(async () => {
  server = await startServer({}, { statement_timeout: '500', query_timeout: '600' });
  ada = await addAccount(server, { isAdmin: true });
  admin = openBrowser(server);
  await login(admin, ada).expect(303);
  await server.pool.query(
    `CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql
       AS 'BEGIN PERFORM pg_sleep(0.8); RETURN coalesce(NEW, OLD); END'`,
  );
  for (const [table, change] of TAKEN_BACK) {
    await server.pool.query(
      `CREATE TRIGGER slow BEFORE ${change} ON ${table} FOR EACH ROW EXECUTE FUNCTION slow()`,
    );
  }
});
afterAll(() => server.close());

const press = (path: string, form: object = {}) =>
  admin.post(`/console/${path}`).type('form').send(form);

// Whoever logs in again and again, for days, could otherwise not be locked out any more.
describe('when there is so much to take back that it takes longer than other queries may', () => {
  it.each<[string, number, (scene: Scene) => PromiseLike<{ status: number }>]>([
    ['disabling the user', 303, ({ grant }) => press(`users/${grant.userId}/disable`)],
    [
      'resetting their password',
      200,
      ({ grant }) => press(`users/${grant.userId}/reset-password`, { confirm: 'yes' }),
    ],
    ['closing their sessions', 303, ({ grant }) => press(`users/${grant.userId}/end-sessions`)],
    ['disabling the app', 303, ({ app }) => press(`apps/${app.clientId}/disable`)],
    [
      'their logout',
      200,
      ({ cookieValue }) =>
        openBrowser(server).post('/logout').set('cookie', `author=${cookieValue}`),
    ],
  ])('%s still works', async (_, status, act) => {
    const scene = await newScene(server);
    const { refresh_token } = await firstTokens(server, scene);
    await newCode(server, scene);
    expect((await act(scene)).status).toBe(status);
    expect((await refresh(server, scene, refresh_token)).status).toBeGreaterThanOrEqual(400);
    const { rowCount } = await server.pool.query(
      'SELECT FROM authorization_codes WHERE client_id = $1 AND used_at IS NULL',
      [scene.app.clientId],
    );
    expect(rowCount).toBe(0);
  });
});
