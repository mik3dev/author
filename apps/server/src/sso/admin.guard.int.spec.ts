import type { NestExpressApplication } from '@nestjs/platform-express';
import type { Express } from 'express';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { addAccount, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { UsersRepository } from '../users/users.repository.js';

// Written by hand on purpose. A new public route needs a line here, and a reason.
const PUBLIC = [
  'GET /', // only sends to /login
  'GET /.well-known/jwks.json', // the keys are public
  'GET /.well-known/oauth-authorization-server', // what apps configure themselves with
  'GET /.well-known/openid-configuration', // the same document
  'GET /authorize', // apps send browsers here; the login comes after
  'GET /end-session', // ends only the session of its own cookie, with a hint for it, or asks
  'GET /healthz',
  'GET /login',
  'GET /login/password', // checks the restricted session itself
  'GET /logout', // only sends to /end-session
  'GET /setup', // needs the setup code
  'GET /userinfo', // checks an access token itself
  'POST /authorize', // the same, from a form of the app
  'POST /end-session', // only sends to the same with GET
  'POST /login',
  'POST /login/password',
  'POST /logout', // ends only the session of its own cookie
  'POST /revoke', // authenticates the app itself
  'POST /setup',
  'POST /token', // authenticates the app itself
  'POST /userinfo', // the same as with GET
];

// What else Express runs, in order. A mounted router or app would be one more, and its routes are
// not in `routesOf`: look at anything new here before adding it.
const LAYERS = [
  '', // Nest's request hooks
  'cors', // answers only preflights
  '', // the files of public/
  'markBoosted', // only reads a header
  'urlencodedParser',
  'withRequestAddress', // only reads the address
  '', // Nest's 404
  '', // Nest's error handler
];

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
});
afterAll(() => server.close());

const layersOf = (app: NestExpressApplication) =>
  (app.getHttpAdapter().getInstance() as Express).router.stack;

/** Every registered route, as `METHOD /path`. */
const routesOf = (app: NestExpressApplication): string[] =>
  layersOf(app)
    .flatMap(({ route }) => (route ? [route] : []))
    .flatMap(route => route.stack.map(({ method }) => `${method.toUpperCase()} ${route.path}`));

async function signedIn(options: { isAdmin: boolean }) {
  const account = await addAccount(server, options);
  const browser = openBrowser(server);
  await login(browser, account).expect(303);
  return { account, browser };
}

describe('AdminGuard', () => {
  it('closes every route that is not marked public', async () => {
    const routes = routesOf(server.app);
    expect(routes).toEqual(expect.arrayContaining([...PUBLIC, 'GET /console']));
    for (const route of routes.filter(name => !PUBLIC.includes(name))) {
      const [method, path] = route.split(' ') as [string, string];
      const res = await fetch(server.address + path, {
        method,
        redirect: 'manual',
        headers: { origin: server.url },
      });
      expect([303, 401], route).toContain(res.status);
      if (res.status === 303) expect(res.headers.get('location'), route).toBe('/login');
    }
  });

  it('has no other way in: every layer that is not a route is a known one', () => {
    const others = layersOf(server.app).filter(({ route }) => !route);
    expect(others.map(({ handle }) => handle.name)).toEqual(LAYERS);
  });

  it('opens the console to an admin only', async () => {
    const admin = await signedIn({ isAdmin: true });
    await admin.browser.get('/console').expect(303).expect('location', '/console/apps');
    const other = await signedIn({ isAdmin: false });
    const res = await other.browser.get('/console').expect(403);
    expect(res.text).toContain('Request refused');
  });

  it('treats HEAD like GET', async () => {
    await request(server.address).head('/console').expect(303).expect('location', '/login');
  });

  it('checks the user on every request: a demotion or a block takes effect at once', async () => {
    const users = server.app.get(UsersRepository);
    await addAccount(server, { isAdmin: true }); // so that the others are never the last admin
    const demoted = await signedIn({ isAdmin: true });
    await users.setAdmin(demoted.account.id, false);
    await demoted.browser.get('/console').expect(403);
    const blocked = await signedIn({ isAdmin: true });
    await users.setDisabled(blocked.account.id, true);
    await blocked.browser.get('/console').expect(303).expect('location', '/login');
  });
});
