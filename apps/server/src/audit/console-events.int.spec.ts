import { randomUUID } from 'node:crypto';
import { Logger } from '@nestjs/common';
import type { Response } from 'supertest';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
  vi,
} from 'vitest';
import { addApp, CALLBACK } from '../../test/apps.js';
import { type EventRow, eventsIn, refuseEvents } from '../../test/audit.js';
import { type Account, addAccount, type Browser, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureLogs } from '../../test/logs.js';
import { writingRoutes } from '../../test/routes.js';
import { type AppRecord, AppsRepository } from '../apps/apps.repository.js';
import { settingsDigest } from '../apps/apps.service.js';
import { DbKeyStore, type KeyLine } from '../keys/db-key-store.js';
import { sha256Hex } from '../opaque.js';
import { UsersRepository } from '../users/users.repository.js';
import type { Action } from './audit-event.js';

const ADDRESS = '10.9.8.7';

let server: TestServer;
let users: UsersRepository;
let apps: AppsRepository;
let ada: Account;
let admin: Browser;
let adminSid: string;
/** The user that a case is about, new for each test and signed in. */
let target: Account;
/** The app that a case is about, new for each test. */
let app: AppRecord;
/** The files that the exports of these tests have sent. */
let files: string[] = [];

const sidOf = async ({ id }: Account): Promise<string> =>
  (
    await server.pool.query<{ sid: string }>('SELECT sid FROM sso_sessions WHERE user_id = $1', [
      id,
    ])
  ).rows[0]!.sid;

beforeAll(async () => {
  server = await startServer();
  users = server.app.get(UsersRepository);
  apps = server.app.get(AppsRepository);
  ada = await addAccount(server, { isAdmin: true });
  admin = openBrowser(server).set('x-forwarded-for', ADDRESS);
  await login(admin, ada).expect(303);
  adminSid = await sidOf(ada);
});
beforeEach(async () => {
  target = await addAccount(server);
  await login(openBrowser(server), target).expect(303);
  app = await addApp(server);
});
afterEach(() => {
  vi.restoreAllMocks();
});
afterAll(() => server.close());

const post = async (path: string, form: object = {}): Promise<Response> =>
  admin.post(path).type('form').send(form);
const act = (action: string, form?: object): Promise<Response> =>
  post(`/console/users/${target.id}/${action}`, form);
const actOnApp = (action: string, form?: object): Promise<Response> =>
  post(`/console/apps/${app.clientId}/${action}`, form);

/** What the form of an app sends. */
const appForm = {
  name: 'Notes',
  type: 'web',
  redirectUris: CALLBACK,
  postLogoutRedirectUris: '',
  audience: '',
  extraScopes: 'notes:read',
  refreshEnabled: 'on',
};
const createApp = (): Promise<Response> => post('/console/apps', appForm);
const updateApp = (): Promise<Response> =>
  post(`/console/apps/${app.clientId}`, { ...appForm, settings: settingsDigest(app) });
const deleteApp = (): Promise<Response> => actOnApp('delete', { confirm: 'yes' });
const regenerateSecret = (): Promise<Response> => actOnApp('secret', { confirm: 'yes' });

const exportEvents = async (): Promise<Response> => {
  const answer = await post('/console/audit/export', { app: app.clientId });
  if (answer.type === 'text/csv') files = [...files, answer.text];
  return answer;
};

const signingKid = async (line: KeyLine): Promise<string> =>
  (await server.app.get(DbKeyStore).list()).find(
    key => key.line === line && key.status === 'active',
  )!.kid;

interface Case {
  action: Action;
  /** What has to be so for the change to change something. */
  prepare?(): Promise<unknown>;
  run(): Promise<Response>;
  /** Whom or what the event is about. */
  about(): Promise<Partial<EventRow>>;
  /** What the change would change. */
  unchanged(): Promise<unknown>;
  /** The field of the log line that says who did it, when it is not `adminId`. */
  who?: 'actorId';
}

const ofTarget = {
  about: async () => ({ user_id: target.id, client_id: null }),
  unchanged: async () => [
    await users.list(),
    (await server.pool.query('SELECT * FROM sso_sessions ORDER BY sid')).rows,
  ],
};

const ofApp = {
  about: async () => ({ user_id: null, client_id: app.clientId, app_name: 'App' }),
  unchanged: async () => (await server.pool.query('SELECT * FROM apps ORDER BY client_id')).rows,
};

/** Every route of the console that is not a GET. One without a line here fails the test below. */
const CASES: Record<string, Case> = {
  'POST /console/users': {
    ...ofTarget,
    action: 'user.create',
    run: () => post('/console/users', { name: 'Grace', email: `${randomUUID()}@example.com` }),
    about: async () => ({ user_id: (await users.list()).at(-1)!.id, client_id: null }),
  },
  'POST /console/users/:id/disable': {
    ...ofTarget,
    action: 'user.disable',
    run: () => act('disable'),
  },
  'POST /console/users/:id/enable': {
    ...ofTarget,
    action: 'user.enable',
    prepare: () => users.setDisabled(target.id, true),
    run: () => act('enable'),
  },
  'POST /console/users/:id/reset-password': {
    ...ofTarget,
    action: 'user.reset-password',
    run: () => act('reset-password', { confirm: 'yes' }),
  },
  'POST /console/users/:id/end-sessions': {
    ...ofTarget,
    action: 'user.end-sessions',
    run: () => act('end-sessions'),
  },
  // A route with two actions has a case for each.
  'POST /console/users/:id/admin#grant': {
    ...ofTarget,
    action: 'user.grant-admin',
    run: () => act('admin', { admin: 'grant' }),
  },
  'POST /console/users/:id/admin#revoke': {
    ...ofTarget,
    action: 'user.revoke-admin',
    prepare: () => users.setAdmin(target.id, true),
    run: () => act('admin', { admin: 'revoke' }),
  },
  'POST /console/users/:id/auditor': {
    ...ofTarget,
    action: 'user.grant-auditor',
    run: () => act('auditor', { auditor: 'grant' }),
  },
  'POST /console/users/:id/auditor#revoke': {
    ...ofTarget,
    action: 'user.revoke-auditor',
    prepare: () => users.setAuditor(target.id, true),
    run: () => act('auditor', { auditor: 'revoke' }),
  },
  'POST /console/apps': {
    ...ofApp,
    action: 'app.create',
    run: createApp,
    about: async () => ({
      user_id: null,
      client_id: (await apps.list()).at(-1)!.clientId,
      app_name: 'Notes',
    }),
  },
  'POST /console/apps/:id': {
    ...ofApp,
    action: 'app.update',
    run: updateApp,
    about: async () => ({ ...(await ofApp.about()), app_name: 'Notes' }),
  },
  // The app is gone by then, and its event still has its name.
  'POST /console/apps/:id/delete': { ...ofApp, action: 'app.delete', run: deleteApp },
  'POST /console/apps/:id/secret': { ...ofApp, action: 'app.secret', run: regenerateSecret },
  'POST /console/apps/:id/disable': {
    ...ofApp,
    action: 'app.disable',
    run: () => actOnApp('disable'),
  },
  'POST /console/apps/:id/enable': {
    ...ofApp,
    action: 'app.enable',
    prepare: () => actOnApp('disable'),
    run: () => actOnApp('enable'),
  },
  'POST /console/keys/rotate': {
    action: 'keys.rotated',
    // Or it is too soon after the one of the test before.
    prepare: () =>
      server.pool.query('UPDATE signing_keys SET retired_at_ms = retired_at_ms - $1', [
        15 * 60_000,
      ]),
    run: () => post('/console/keys/rotate'),
    about: async () => ({
      user_id: null,
      client_id: null,
      details: { accessKid: await signingKid('access'), idKid: await signingKid('id') },
    }),
    unchanged: async () =>
      (await server.pool.query('SELECT * FROM signing_keys ORDER BY kid')).rows,
  },
  // Changes nothing, but sends a file.
  'POST /console/audit/export': {
    action: 'audit.exported',
    run: exportEvents,
    about: async () => ({ user_id: null, client_id: null }),
    unchanged: async () => files,
    who: 'actorId', // an auditor may be the one
  },
};

describe('what an administrator does', () => {
  it('has a case for every route', () => {
    const routes = Object.keys(CASES).map(name => name.split('#')[0]!);
    expect([...new Set(routes)].sort()).toEqual(writingRoutes(server.app));
  });

  it.each(Object.entries(CASES))('%s leaves one event', async (_, one) => {
    await one.prepare?.();
    const before = await one.unchanged();
    const earlier = await eventsIn(server.pool);
    const log = captureLogs();
    expect((await one.run()).status).toBeLessThan(400);
    expect(await one.unchanged()).not.toEqual(before);

    const [row, ...others] = (await eventsIn(server.pool)).slice(earlier.length);
    expect(others).toEqual([]);
    expect(row).toMatchObject({
      action: one.action,
      outcome: 'ok',
      actor_id: ada.id,
      sid: adminSid,
      ip: ADDRESS,
      ...(await one.about()),
    });
    expect(log.raw()).toMatchObject([
      { [one.who ?? 'adminId']: ada.id, at: row!.at.toISOString(), ip: ADDRESS, auditId: row!.id },
    ]);
  });

  it.each(Object.entries(CASES))('%s does nothing without its event', async (_, one) => {
    await one.prepare?.();
    const before = await one.unchanged();
    const earlier = await eventsIn(server.pool);
    const log = captureLogs();
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    onTestFinished(await refuseEvents(server.pool, one.action));
    expect((await one.run()).status).toBe(500);
    expect(await one.unchanged()).toEqual(before);
    expect(await eventsIn(server.pool)).toEqual(earlier);
    expect(log.raw()).toEqual([]);
    expect(error).toHaveBeenCalledOnce();
  });
});

describe('a flag', () => {
  const flags = Object.entries(CASES).filter(([, { action }]) =>
    /\.(disable|enable|grant-.*|revoke-.*)$/.test(action),
  );

  it('is one of eight', () => expect(flags).toHaveLength(8));

  it.each(flags)('that has the value already says so in its event: %s', async (_, one) => {
    await one.prepare?.();
    const earlier = await eventsIn(server.pool);
    for (let i = 0; i < 2; i++) expect((await one.run()).status).toBe(303);
    expect((await eventsIn(server.pool)).slice(earlier.length)).toMatchObject([
      { action: one.action, details: null },
      { action: one.action, details: { unchanged: true } },
    ]);
  });
});

describe('the event of an app', () => {
  const lastDetails = async () => (await eventsIn(server.pool)).at(-1)!.details;

  it('has all the fields of a new one', async () => {
    await createApp();
    expect(await lastDetails()).toEqual({
      changes: {
        name: { after: 'Notes' },
        type: { after: 'web' },
        redirectUris: { after: [CALLBACK] },
        postLogoutRedirectUris: { after: [] },
        audience: { after: null },
        extraScopes: { after: ['notes:read'] },
        refreshEnabled: { after: true },
      },
    });
  });

  it('has the fields that an edit changes, before and after', async () => {
    await updateApp();
    expect(await lastDetails()).toEqual({
      changes: {
        name: { before: 'App', after: 'Notes' },
        extraScopes: { before: [], after: ['notes:read'] },
      },
    });
  });

  it('has all the fields of a deleted one', async () => {
    await deleteApp();
    expect(await lastDetails()).toEqual({
      changes: {
        name: { before: 'App' },
        type: { before: 'web' },
        redirectUris: { before: [CALLBACK] },
        postLogoutRedirectUris: { before: [] },
        audience: { before: null },
        extraScopes: { before: [] },
        refreshEnabled: { before: true },
      },
    });
  });

  it.each([
    ['app.secret', regenerateSecret],
    ['app.disable', () => actOnApp('disable')],
  ])('has no details: %s', async (action, run) => {
    await run();
    expect((await eventsIn(server.pool)).at(-1)).toMatchObject({ action, details: null });
  });

  it('leaves the changes out of the log', async () => {
    const log = captureLogs();
    for (const run of [updateApp, deleteApp]) await run();
    const line = {
      event: 'admin.action',
      clientId: app.clientId,
      adminId: ada.id,
      at: expect.any(String),
      ip: ADDRESS,
      auditId: expect.any(String),
    };
    expect(log.raw()).toEqual([
      { ...line, action: 'app.update' },
      { ...line, action: 'app.delete' },
    ]);
  });

  it.each([
    ['created', createApp],
    ['given a new one', regenerateSecret],
  ])('holds neither its secret nor the hash, nor does the log: %s', async (_, run) => {
    const earlier = await eventsIn(server.pool);
    const log = captureLogs();
    const { text } = await run();
    const secret = /id="client-secret">([\w-]{43})</.exec(text)![1]!;
    const added = (await eventsIn(server.pool)).slice(earlier.length);
    expect(added).toHaveLength(1);
    const written = JSON.stringify([added, log.lines()]);
    expect(written).not.toContain(secret);
    expect(written).not.toContain(sha256Hex(secret));
  });

  it.each([
    ['another type', () => ({ ...appForm, type: 'public', settings: settingsDigest(app) }), 400],
    ['settings that were changed meanwhile', () => ({ ...appForm, settings: 'old' }), 409],
  ])('is not written for an edit that is refused: %s', async (_, form, status) => {
    const earlier = await eventsIn(server.pool);
    const log = captureLogs();
    expect((await post(`/console/apps/${app.clientId}`, form())).status).toBe(status);
    expect(await eventsIn(server.pool)).toEqual(earlier);
    expect(log.raw()).toEqual([]);
  });
});

describe('the session of an event', () => {
  // Like everything else that they did in it until then.
  it('is the one that asked, also when a reset of their own password gives them another', async () => {
    await users.setAdmin(target.id, true);
    const browser = openBrowser(server);
    await server.pool.query('DELETE FROM sso_sessions WHERE user_id = $1', [target.id]);
    await login(browser, target).expect(303);
    const asked = await sidOf(target);
    await browser
      .post(`/console/users/${target.id}/reset-password`)
      .type('form')
      .send({ confirm: 'yes' })
      .expect(200);
    expect(await sidOf(target)).not.toBe(asked);
    expect((await eventsIn(server.pool)).at(-1)).toMatchObject({
      action: 'user.reset-password',
      actor_id: target.id,
      user_id: target.id,
      sid: asked,
    });
  });
});
