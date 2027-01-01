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
import { type EventRow, eventsIn, refuseEvents } from '../../test/audit.js';
import { type Account, addAccount, type Browser, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureLogs } from '../../test/logs.js';
import { writingRoutes } from '../../test/routes.js';
import { UsersRepository } from '../users/users.repository.js';
import type { Action } from './audit-event.js';

const ADDRESS = '10.9.8.7';

let server: TestServer;
let users: UsersRepository;
let ada: Account;
let admin: Browser;
let adminSid: string;
/** The user that a case is about, new for each test and signed in. */
let target: Account;

const sidOf = async ({ id }: Account): Promise<string> =>
  (
    await server.pool.query<{ sid: string }>('SELECT sid FROM sso_sessions WHERE user_id = $1', [
      id,
    ])
  ).rows[0]!.sid;

beforeAll(async () => {
  server = await startServer();
  users = server.app.get(UsersRepository);
  ada = await addAccount(server, { isAdmin: true });
  admin = openBrowser(server).set('x-forwarded-for', ADDRESS);
  await login(admin, ada).expect(303);
  adminSid = await sidOf(ada);
});
beforeEach(async () => {
  target = await addAccount(server);
  await login(openBrowser(server), target).expect(303);
});
afterEach(() => {
  vi.restoreAllMocks();
});
afterAll(() => server.close());

const post = async (path: string, form: object = {}): Promise<Response> =>
  admin.post(path).type('form').send(form);
const act = (action: string, form?: object): Promise<Response> =>
  post(`/console/users/${target.id}/${action}`, form);

interface Case {
  action: Action;
  /** What has to be so for the change to change something. */
  prepare?(): Promise<unknown>;
  run(): Promise<Response>;
  /** Whom or what the event is about. */
  about(): Promise<Partial<EventRow>>;
  /** What the change would change. */
  unchanged(): Promise<unknown>;
}

const ofTarget = {
  about: async () => ({ user_id: target.id, client_id: null }),
  unchanged: async () => [
    await users.list(),
    (await server.pool.query('SELECT * FROM sso_sessions ORDER BY sid')).rows,
  ],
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
};

/** They leave no event yet. */
const PENDING = [
  'POST /console/apps',
  'POST /console/apps/:id',
  'POST /console/apps/:id/delete',
  'POST /console/apps/:id/disable',
  'POST /console/apps/:id/enable',
  'POST /console/apps/:id/secret',
  'POST /console/keys/rotate',
];

describe('what an administrator does', () => {
  it('has a case for every route', () => {
    const routes = Object.keys(CASES).map(name => name.split('#')[0]!);
    expect([...new Set([...routes, ...PENDING])].sort()).toEqual(writingRoutes(server.app));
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
      { adminId: ada.id, at: row!.at.toISOString(), ip: ADDRESS, auditId: row!.id },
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
