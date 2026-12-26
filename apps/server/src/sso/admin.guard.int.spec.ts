import type { NestExpressApplication } from '@nestjs/platform-express';
import type { Express } from 'express';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { addAccount, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { UsersRepository } from '../users/users.repository.js';

// Written by hand on purpose. A new public route needs a line here, and a reason.
const PUBLIC = [
  'GET /.well-known/jwks.json', // the keys are public
  'GET /healthz',
  'GET /login',
  'GET /login/password', // checks the restricted session itself
  'GET /setup', // needs the setup code
  'POST /login',
  'POST /login/password',
  'POST /setup',
];

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
});
afterAll(() => server.close());

/** Every registered route, as `METHOD /path`. */
function routesOf(app: NestExpressApplication): string[] {
  const { stack } = (app.getHttpAdapter().getInstance() as Express).router;
  return stack
    .flatMap(({ route }) => (route ? [route] : []))
    .flatMap(route => route.stack.map(({ method }) => `${method.toUpperCase()} ${route.path}`));
}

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
      const res = await fetch(server.url + path, {
        method,
        redirect: 'manual',
        headers: { origin: server.url },
      });
      expect([303, 401], route).toContain(res.status);
      if (res.status === 303) expect(res.headers.get('location'), route).toBe('/login');
    }
  });

  it('opens the console to an admin only', async () => {
    const admin = await signedIn({ isAdmin: true });
    await admin.browser.get('/console').expect(303).expect('location', '/console/apps');
    const other = await signedIn({ isAdmin: false });
    const res = await other.browser.get('/console').expect(403);
    expect(res.text).toContain('Request refused');
  });

  it('treats HEAD like GET', async () => {
    await request(server.url).head('/console').expect(303).expect('location', '/login');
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
