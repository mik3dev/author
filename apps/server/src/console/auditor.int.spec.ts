import type { Express } from 'express';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { addApp, CALLBACK } from '../../test/apps.js';
import { eventsIn } from '../../test/audit.js';
import {
  type Account,
  addAccount,
  type Browser,
  changePassword,
  login,
  openBrowser,
} from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { routesOf } from '../../test/routes.js';
import { exchange, newCode, newScene, partsOf, refresh } from '../../test/token-client.js';
import type { AppRecord } from '../apps/apps.repository.js';
import { UsersRepository } from '../users/users.repository.js';

// Written by hand on purpose. A new route for auditors needs a line here, and a reason.
const FOR_AUDITORS: Record<string, number> = {
  'GET /console': 303, // only sends to the first page of each role
  'GET /console/apps': 200,
  'GET /console/apps/:id': 200,
  'GET /console/audit': 200, // what the role is for
  'GET /console/audit/export': 303, // only sends to the page
  'POST /console/audit/export': 200, // changes nothing but the log that says so
  'GET /console/users': 200,
  'GET /console/users/:id': 200,
};
/** Of those, the only ones that are not to read. */
const EXPORTS = ['POST /console/audit/export'];
const HINT = 'An auditor can read the audit log, the apps and the users, and change nothing.';

let server: TestServer;
let users: UsersRepository;
/** The only administrator. */
let ada: Account;
let admin: Browser;
let eve: Account;
let auditor: Browser;
/** Whom and what the pages are about, new for each test. */
let target: Account;
let app: AppRecord;

async function signedIn(options?: Parameters<typeof addAccount>[1]) {
  const account = await addAccount(server, options);
  const browser = openBrowser(server);
  await login(browser, account).expect(303);
  return { account, browser };
}

beforeAll(async () => {
  server = await startServer();
  users = server.app.get(UsersRepository);
  ({ account: ada, browser: admin } = await signedIn({ isAdmin: true }));
  ({ account: eve, browser: auditor } = await signedIn({ isAuditor: true }));
});
beforeEach(async () => {
  target = await addAccount(server);
  app = await addApp(server, { extraScopes: ['notes:read', 'notes:write'] });
});
afterAll(() => server.close());

const pathOf = ({ id }: { id: string }) => `/console/users/${id}`;
const post = (browser: Browser, path: string, form: object = {}) =>
  browser.post(path).type('form').send(form);
const setRole = (user: { id: string }, role: 'admin' | 'auditor', value: string) =>
  post(admin, `${pathOf(user)}/${role}`, { [role]: value });
const pageFor = async (browser: Browser, path: string): Promise<string> =>
  (await browser.get(path).expect(200)).text;
const formsIn = (text: string): string[] =>
  [...text.matchAll(/<form\b[^>]*action="([^"]*)"/g)].map(([, action]) => action!);

describe('the routes of the console', () => {
  /** Enough for most of them to do what they do, if the guard let it through. */
  const form = {
    ...{ name: 'Notes', email: 'notes@example.com', type: 'web', redirectUris: CALLBACK },
    ...{ postLogoutRedirectUris: '', audience: '', extraScopes: '' },
    ...{ confirm: 'yes', admin: 'grant', auditor: 'grant' },
  };
  const ask = async (browser: Browser, route: string, as?: 'HEAD') => {
    const [method, path] = route.split(' ') as [string, string];
    const url = path.replace(':id', path.includes('/apps/') ? app.clientId : target.id);
    if (as === 'HEAD') return browser.head(url);
    return method === 'GET' ? browser.get(url) : post(browser, url, form);
  };
  const consoleRoutes = () => routesOf(server.app).filter(route => / \/console(\/|$)/.test(route));
  const TABLES = ['users', 'apps', 'signing_keys', 'sso_sessions', 'audit_events'];
  const everything = () =>
    Promise.all(
      TABLES.map(async name =>
        // A refusal is an event too, and so is an export: only what somebody changed counts.
        (await server.pool.query(`SELECT to_jsonb(t) AS row FROM ${name} t`)).rows
          .map(({ row }) => JSON.stringify(row))
          .filter(row => !/console\.refused|audit\.exported/.test(row))
          .sort(),
      ),
    );

  it('are open to an auditor only as listed here, to read and to export', async () => {
    const routes = consoleRoutes();
    expect(routes).toEqual(expect.arrayContaining(Object.keys(FOR_AUDITORS)));
    expect(routes.length).toBeGreaterThan(20);
    const before = await everything();
    for (const route of routes) {
      const { status } = await ask(auditor, route);
      expect(status, route).toBe(FOR_AUDITORS[route] ?? 403);
      if (!route.startsWith('GET ')) expect(status === 200, route).toBe(EXPORTS.includes(route));
      // Express answers HEAD with the route of GET.
      else expect((await ask(auditor, route, 'HEAD')).status, `HEAD ${route}`).toBe(status);
    }
    expect(await everything()).toEqual(before);
  });

  it('are closed to a user and to nobody', async () => {
    const { browser: user } = await signedIn();
    const before = await everything();
    for (const route of consoleRoutes()) {
      expect((await ask(user, route)).status, route).toBe(403);
      const { status, headers } = await ask(openBrowser(server), route);
      expect(status, route).toBe(route.startsWith('GET ') ? 303 : 401);
      if (status === 303) expect(headers.location, route).toBe('/login');
    }
    expect(await everything()).toEqual(before);
  });

  it('are all open to an administrator', async () => {
    for (const route of consoleRoutes()) {
      const { status, headers } = await ask(admin, route);
      expect([200, 201, 303, 400, 409, 429], route).toContain(status);
      expect(headers.location, route).not.toBe('/login');
      // The one before may have deleted it.
      if (route.endsWith('/delete')) app = await addApp(server);
    }
    await users.setAdmin(target.id, false); // so that Ada is the only one again
  });
});

describe('the pages of an auditor', () => {
  it('have no form but the one to sign out, and no way to what is closed', async () => {
    await users.setDisabled(target.id, true);
    for (const path of [
      ...['/console/apps', `/console/apps/${app.clientId}`, '/console/users'],
      ...[pathOf(target), pathOf(ada), pathOf(eve)],
    ]) {
      const text = await pageFor(auditor, path);
      expect(formsIn(text), path).toEqual(['/logout']);
      expect(text.match(/<form\b/g), path).toHaveLength(1);
      expect(text.match(/<button\b/g), path).toHaveLength(1);
      expect(text, path).not.toMatch(/<(input|textarea|select)\b/);
      expect(text, path).not.toMatch(/New app|New user|Keys|\/console\/keys|\/new"/);
    }
  });

  it('do not offer to register the first app', async () => {
    await server.pool.query('DELETE FROM apps');
    const text = await pageFor(auditor, '/console/apps');
    expect(text).toContain('No apps yet');
    expect(text).not.toMatch(/New app|\/console\/apps\/new|Register one/);
    expect(await pageFor(admin, '/console/apps')).toContain('Register one');
  });

  it('show the settings of an app to read', async () => {
    const text = await pageFor(auditor, `/console/apps/${app.clientId}`);
    const settings = /<h2 id="settings-title">[^]*?<dl>([^]*?)<\/dl>/.exec(text)![1]!;
    const plain = settings.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ');
    expect(plain.trim()).toBe(
      [
        ...['Name App', `Redirect URIs ${CALLBACK}`, 'Post-logout redirect URIs None'],
        ...['API audience None', 'Extra scopes notes:read notes:write', 'Issue refresh tokens Yes'],
      ].join(' '),
    );
    expect(text.match(/<dt>Type<\/dt>\s*<dd>Web<\/dd>/g)).toHaveLength(1); // above the settings
    expect(await pageFor(admin, `/console/apps/${app.clientId}`)).toContain('<textarea');
  });

  // Whatever asks for them: no route gives an auditor these today.
  it.each([
    [
      'app-detail',
      () => ({
        ...{ secret: 'a-new-secret', notice: 'App created.', changed: true },
        ...{ problems: [{ field: 'name', label: 'Name' }], app: { clientId: 'id', name: 'App' } },
      }),
    ],
    [
      'user-detail',
      () => ({
        ...{ password: 'a-new-secret', notice: 'User created.', refusal: 'Refused.', self: true },
        user: { id: 'id', name: 'Grace', created: {} },
      }),
    ],
  ])('show nothing of what only follows a change: %s', async (view, page) => {
    const express = server.app.getHttpAdapter().getInstance() as Express;
    const render = (roles: object) =>
      new Promise<string>((resolve, reject) => {
        const options = { layout: 'console/layout', ...page(), ...roles };
        express.render(`console/${view}`, options, (error, html) =>
          error ? reject(error) : resolve(html),
        );
      });
    expect(await render({ canManage: true, canAudit: true })).toContain('a-new-secret');
    for (const roles of [{ canAudit: true }, {}]) {
      const text = await render(roles);
      expect(text).not.toMatch(/a-new-secret|created\.|Refused\.|Nothing was saved/);
      expect(formsIn(text)).toEqual(['/logout']);
    }
  });
});

describe('the first page', () => {
  const firstPage = async (browser: Browser): Promise<string> =>
    (await browser.get('/console').expect(303)).headers.location!;

  it.each([
    ['an auditor', { isAuditor: true }, '/console/audit'],
    ['an administrator', { isAdmin: true }, '/console/apps'],
    ['who is both', { isAdmin: true, isAuditor: true }, '/console/apps'],
  ])('of %s is theirs, after a login too', async (_, roles, page) => {
    const account = await addAccount(server, roles);
    const browser = openBrowser(server);
    await login(browser, account).expect(303).expect('location', '/console');
    expect(await firstPage(browser)).toBe(page);
    await browser.get('/login').expect(303).expect('location', '/console');
    await users.setAdmin(account.id, false);
  });

  it('comes after an auditor has replaced a temporary password too', async () => {
    const account = await addAccount(server, { isAuditor: true, mustChangePassword: true });
    const browser = openBrowser(server);
    await login(browser, account).expect(303).expect('location', '/login/password');
    await browser.get('/console').expect(303).expect('location', '/login');
    await changePassword(browser, 'a password of my own')
      .expect(303)
      .expect('location', '/console');
  });
});

describe('making somebody an auditor', () => {
  it('takes effect on the next request, and so does removing it', async () => {
    const { account, browser } = await signedIn();
    await browser.get('/console/users').expect(403);
    await setRole(account, 'auditor', 'grant')
      .expect(303)
      .expect('location', `${pathOf(account)}?notice=auditor-granted`);
    expect(await users.findById(account.id)).toMatchObject({ isAdmin: false, isAuditor: true });
    await browser.get('/console/users').expect(200);
    await setRole(account, 'auditor', 'revoke')
      .expect(303)
      .expect('location', `${pathOf(account)}?notice=auditor-revoked`);
    expect(await users.findById(account.id)).toMatchObject({ isAuditor: false });
    await browser.get('/console/users').expect(403);
  });

  it('has a button that says what it does, and a notice that says what it did', async () => {
    const before = await pageFor(admin, pathOf(target));
    expect(before).toContain(HINT);
    expect(before).toMatch(/name="auditor" value="grant">Make auditor</);
    await setRole(target, 'auditor', 'grant').expect(303);
    const granted = await pageFor(admin, `${pathOf(target)}?notice=auditor-granted`);
    expect(granted).toContain('They are an auditor now.');
    expect(granted).toMatch(/name="auditor" value="revoke">Remove auditor</);
    const revoked = await pageFor(admin, `${pathOf(target)}?notice=auditor-revoked`);
    expect(revoked).toContain('They are not an auditor any more.');
  });

  it('refuses a form that says neither, and its address leads back to the user', async () => {
    const earlier = await eventsIn(server.pool);
    for (const value of ['', 'yes']) await setRole(target, 'auditor', value).expect(400);
    await admin
      .get(`${pathOf(target)}/auditor`)
      .expect(303)
      .expect('location', pathOf(target));
    expect(await users.findById(target.id)).toMatchObject({ isAuditor: false });
    expect(await eventsIn(server.pool)).toEqual(earlier);
  });

  it('can be done to oneself, and leaves the console open', async () => {
    await setRole(ada, 'auditor', 'grant').expect(303);
    await setRole(ada, 'auditor', 'revoke').expect('location', /notice=auditor-revoked$/);
    await admin.get('/console/keys').expect(200);
  });

  it('shows in the list of users and on their page', async () => {
    const roleOf = async ({ id }: Account): Promise<string> => {
      const row = new RegExp(`${pathOf({ id })}"[^]*?data-label="Role">([^<]*)<`);
      return row.exec(await pageFor(admin, '/console/users'))![1]!;
    };
    const both = await addAccount(server, { isAdmin: true, isAuditor: true });
    expect(await roleOf(both)).toBe('Administrator, auditor');
    await users.setAdmin(both.id, false);
    expect(await roleOf(both)).toBe('Auditor');
    expect(await roleOf(ada)).toBe('Administrator');
    expect(await roleOf(target)).toBe('User');
    const isOne = /<dt>Auditor<\/dt>\s*<dd>Yes</;
    expect(await pageFor(auditor, pathOf(both))).toMatch(isOne);
    expect(await pageFor(auditor, pathOf(target))).not.toMatch(isOne);
  });

  it('does not make another administrator: the last one stays', async () => {
    await setRole(ada, 'admin', 'revoke').expect(409);
    await post(admin, `${pathOf(ada)}/disable`).expect(409);
    await admin.get('/console/users').expect(200);
  });
});

describe('what apps are told', () => {
  it('does not say who is an auditor', async () => {
    const scope = ['openid', 'profile', 'email', 'offline_access'];
    /** All that an app gets about the user, without the values. */
    const told = async (isAuditor: boolean) => {
      const scene = await newScene(server, {}, { scope });
      await users.setAuditor(scene.grant.userId, isAuditor);
      const first = (await exchange(server, scene, await newCode(server, scene)).expect(200)).body;
      const second = (await refresh(server, scene, first.refresh_token).expect(200)).body;
      const userinfo = await openBrowser(server)
        .get('/userinfo')
        .set('authorization', `Bearer ${second.access_token}`)
        .expect(200);
      const parts = [first, second].flatMap(({ access_token, id_token }) =>
        [access_token, id_token].filter(Boolean).map(partsOf),
      );
      expect(parts.length).toBeGreaterThanOrEqual(3);
      expect(userinfo.body).toMatchObject({ sub: scene.grant.userId, name: 'Ada' });
      expect(JSON.stringify([parts, userinfo.body])).not.toMatch(/auditor|admin|role/i);
      const names = [first, second, ...parts.map(({ claims }) => claims), userinfo.body];
      return names.map(fields => Object.keys(fields).sort());
    };
    expect(await told(true)).toEqual(await told(false));
  });
});
