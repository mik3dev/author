import { Logger } from '@nestjs/common';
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
import { addApp, authorizeUrl, CALLBACK } from '../../test/apps.js';
import { addEvent, type EventRow, eventsIn, refuseEvents } from '../../test/audit.js';
import {
  type Account,
  addAccount,
  type Browser,
  changePassword,
  login,
  openBrowser,
} from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { browserWith, signInToNotes } from '../../test/logout.js';
import { captureLogs } from '../../test/logs.js';
import type { AppRecord } from '../apps/apps.repository.js';
import { SsoService } from '../sso/sso.service.js';
import type { Action } from './audit-event.js';

const ADDRESS = '10.9.8.6';
const NEW_PASSWORD = 'a brand new passphrase';

let server: TestServer;
let app: AppRecord;
let ada: Account;
let browser: Browser;
beforeAll(async () => {
  server = await startServer();
  app = await addApp(server, { postLogoutRedirectUris: ['https://app.example/out'] });
});
beforeEach(async () => {
  ada = await addAccount(server); // the login limits are per account
  browser = openBrowser(server);
});
afterEach(() => {
  vi.restoreAllMocks();
});
afterAll(() => server.close());

const sessionsOf = async ({ id }: Account) =>
  (
    await server.pool.query<{ sid: string; restricted: boolean }>(
      'SELECT sid, restricted FROM sso_sessions WHERE user_id = $1 ORDER BY sid',
      [id],
    )
  ).rows;
const sidOf = async (account: Account): Promise<string> => (await sessionsOf(account))[0]!.sid;
const codesOf = async ({ id }: Account) =>
  (await server.pool.query('SELECT FROM authorization_codes WHERE user_id = $1', [id])).rows;

/** The events that `run` leaves, the oldest first. */
async function eventsOf(run: () => PromiseLike<unknown>): Promise<EventRow[]> {
  const earlier = await eventsIn(server.pool);
  await run();
  return (await eventsIn(server.pool)).slice(earlier.length);
}

/** All of an event but when, where and the name of the app. */
type Said = [action: Action, fields: Partial<EventRow>];
const expectEvents = (rows: EventRow[], ...expected: Said[]): void => {
  const none = { reason: null, actor_id: null, user_id: null, client_id: null, sid: null };
  expect(rows).toEqual(
    expected.map(([action, fields]) => ({
      ...{ id: expect.any(String), at: expect.any(Date), ip: expect.any(String) },
      ...{ action, outcome: 'ok', details: null, ...none },
      app_name: fields.client_id === undefined ? null : expect.any(String),
      ...fields,
    })),
  );
};
/** Somebody does something themselves. */
const by = ({ id }: Account) => ({ actor_id: id, user_id: id });

const logout = (from: Browser, fields: Record<string, string> = {}) =>
  from.post('/logout').set('origin', server.url).type('form').send(fields);

/** From the app to the login page, which goes on by itself when the session is good enough. */
async function begin(changes?: Parameters<typeof authorizeUrl>[1]): Promise<string> {
  const { headers } = await browser.get(authorizeUrl(app, changes)).expect(303);
  return String(headers.location);
}
const signInToApp = async () =>
  browser
    .get(await begin())
    .expect(303)
    .expect('location', /[?&]code=/);

describe('a login', () => {
  it('leaves an event with its session, and a line', async () => {
    const log = captureLogs();
    const rows = await eventsOf(() =>
      login(browser, ada).set('x-forwarded-for', ADDRESS).expect(303),
    );
    expectEvents(rows, ['login.succeeded', { ...by(ada), sid: await sidOf(ada), ip: ADDRESS }]);
    const [{ id, at }] = rows as [EventRow];
    expect(log.raw()).toEqual([
      { event: 'login.succeeded', userId: ada.id, ip: ADDRESS, at: at.toISOString(), auditId: id },
    ]);
  });

  it('keeps its sid when the same user signs in again', async () => {
    await login(browser, ada).expect(303);
    const sid = await sidOf(ada);
    const rows = await eventsOf(() => login(browser, ada).expect(303));
    expectEvents(rows, ['login.succeeded', { ...by(ada), sid }]);
  });

  it('with a temporary password says so, and then comes the new one', async () => {
    const eve = await addAccount(server, { mustChangePassword: true });
    const first = await eventsOf(() => login(browser, eve).expect(303));
    const restricted = await sidOf(eve);
    expectEvents(first, [
      'login.succeeded',
      { ...by(eve), sid: restricted, details: { temporary: true } },
    ]);

    const log = captureLogs();
    const then = await eventsOf(() => changePassword(browser, NEW_PASSWORD).expect(303));
    const sid = await sidOf(eve);
    expect(sid).not.toBe(restricted);
    expectEvents(
      then,
      ['password.changed', { ...by(eve), sid: restricted }],
      ['login.succeeded', { ...by(eve), sid, details: { afterPasswordChange: true } }],
    );
    const fields = { userId: eve.id, at: expect.any(String), ip: expect.any(String) };
    expect(log.raw()).toEqual([
      { event: 'password.changed', ...fields, auditId: then[0]!.id },
      { event: 'login.succeeded', ...fields, auditId: then[1]!.id },
    ]);
  });

  it('of somebody else on that browser first ends the sessions that were there', async () => {
    await login(browser, ada).expect(303);
    const sid = await sidOf(ada);
    const eve = await addAccount(server);
    const rows = await eventsOf(() => login(browser, eve).expect(303));
    expectEvents(
      rows,
      ['logout', { user_id: ada.id, sid, details: { sids: [sid], replaced: true } }],
      ['login.succeeded', { ...by(eve), sid: await sidOf(eve) }],
    );
  });
});

describe('a logout', () => {
  it.each([
    ['names the app that asked for it', true],
    ['names no app when none did', false],
  ])('leaves an event, which %s', async (_, asked) => {
    await login(browser, ada).expect(303);
    const sid = await sidOf(ada);
    const { clientId } = app;
    const log = captureLogs();
    const rows = await eventsOf(() =>
      logout(browser, asked ? { client_id: clientId } : {}).expect(200),
    );
    const about = asked ? { client_id: clientId, app_name: 'App' } : {};
    expectEvents(rows, ['logout', { ...by(ada), ...about, sid, details: { sids: [sid] } }]);
    expect(log.raw()).toEqual([
      {
        ...{ event: 'logout', userId: ada.id, ...(asked && { clientId }) },
        ...{ at: rows[0]!.at.toISOString(), ip: rows[0]!.ip, auditId: rows[0]!.id },
      },
    ]);
  });

  it('with a hint names the app of the hint', async () => {
    const { app: notes, grant, hint, cookieValue } = await signInToNotes(server);
    const rows = await eventsOf(() =>
      browserWith(server, cookieValue).get('/end-session').query({ id_token_hint: hint }),
    );
    const { userId, sid } = grant;
    const who = { actor_id: userId, user_id: userId, sid };
    expectEvents(rows, ['logout', { ...who, client_id: notes.clientId, details: { sids: [sid] } }]);
  });

  // As a login form sent twice leaves them.
  it('has the current session of the browser as its own, and all those that end', async () => {
    const sso = server.app.get(SsoService);
    const { passwordHash } = ada;
    const { cookieValue: previous } = await sso.start(ada.id, { passwordHash });
    await sso.start(ada.id, { passwordHash, previous });
    const { cookieValue, session } = await sso.start(ada.id, { passwordHash, previous });
    const sids = (await sessionsOf(ada)).map(({ sid }) => sid);
    expect(sids).toHaveLength(2);
    const rows = await eventsOf(() => logout(browserWith(server, cookieValue)).expect(200));
    expectEvents(rows, ['logout', { ...by(ada), sid: session.sid, details: { sids } }]);
  });

  // The browser got its new cookie in another tab, or the answer with it was lost.
  it('with a cookie that a later login replaced has the one session that ends as its own', async () => {
    const sso = server.app.get(SsoService);
    const { passwordHash } = ada;
    const { cookieValue: previous } = await sso.start(ada.id, { passwordHash });
    const { session } = await sso.start(ada.id, { passwordHash, previous });
    const rows = await eventsOf(() => logout(browserWith(server, previous)).expect(200));
    const { sid } = session;
    expectEvents(rows, ['logout', { ...by(ada), sid, details: { sids: [sid] } }]);
  });

  it('of a session that has expired has its user and no actor: nobody was signed in', async () => {
    await login(browser, ada).expect(303);
    const sid = await sidOf(ada);
    await server.pool.query('UPDATE sso_sessions SET expires_at = 1 WHERE sid = $1', [sid]);
    const log = captureLogs();
    const rows = await eventsOf(() => logout(browser).expect(200));
    expectEvents(rows, ['logout', { user_id: ada.id, sid, details: { sids: [sid] } }]);
    expect(log.raw()).toMatchObject([{ event: 'logout', userId: ada.id, auditId: rows[0]!.id }]);
  });

  it('leaves none when there is no session', async () => {
    const log = captureLogs();
    const rows = await eventsOf(async () => {
      await logout(browser).expect(200);
      await logout(browser, { client_id: app.clientId }).expect(200);
      await browser.get('/end-session').expect(200);
    });
    expect(rows).toEqual([]);
    expect(log.raw()).toEqual([]);
  });
});

describe('a sign-in to an app', () => {
  let sid: string;
  let signIn: Said;
  beforeEach(async () => {
    await login(browser, ada).expect(303);
    sid = await sidOf(ada);
    signIn = ['app.sign-in', { ...by(ada), client_id: app.clientId, app_name: 'App', sid }];
  });

  it('leaves one event a minute, and each has its code', async () => {
    const log = captureLogs();
    const rows = await eventsOf(async () => {
      await signInToApp();
      await signInToApp();
    });
    expectEvents(rows, signIn);
    expect(await codesOf(ada)).toHaveLength(2);
    expect(log.raw()).toEqual([
      {
        ...{ event: 'app.sign-in', userId: ada.id, clientId: app.clientId },
        ...{ at: rows[0]!.at.toISOString(), ip: rows[0]!.ip, auditId: rows[0]!.id },
      },
    ]);
  });

  /** One like that of `signInToApp`, but for `changes`. By the clock of Postgres, which decides. */
  async function earlier(secondsAgo: number, changes: Partial<EventRow> = {}): Promise<void> {
    const { rows } = await server.pool.query<{ at: Date }>(
      'SELECT clock_timestamp() - make_interval(secs => $1) AS at',
      [secondsAgo],
    );
    await addEvent(server.pool, {
      ...{ action: 'app.sign-in', ...by(ada), client_id: app.clientId, sid },
      at: rows[0]!.at,
      ...changes,
    });
  }

  it('leaves another one after a minute', async () => {
    await earlier(61);
    expectEvents(await eventsOf(signInToApp), signIn);
  });

  it('leaves none within the minute', async () => {
    await earlier(50);
    expectEvents(await eventsOf(signInToApp));
  });

  it('leaves its own next to one of another app, session or user', async () => {
    const other = '00000000-0000-4000-8000-00000000000c';
    await earlier(1, { client_id: other });
    await earlier(1, { sid: other });
    await earlier(1, { user_id: other });
    expectEvents(await eventsOf(signInToApp), signIn);
  });

  it('leaves one when five come at the same time', async () => {
    const locations = await Promise.all(Array.from({ length: 5 }, () => begin()));
    const rows = await eventsOf(() =>
      Promise.all(locations.map(async location => browser.get(location).expect(303))),
    );
    expectEvents(rows, signIn);
    expect(await codesOf(ada)).toHaveLength(5);
  });

  it('leaves none when it is refused', async () => {
    await logout(browser).expect(200);
    const rows = await eventsOf(async () => {
      const { headers } = await browser.get(await begin({ prompt: 'none' })).expect(303);
      expect(headers.location).toContain(`${CALLBACK}?error=login_required`);
    });
    expect(rows).toEqual([]);
  });
});

describe('without its event', () => {
  /** What `run` answers while the table takes no event of `action`. It leaves no event and no line. */
  async function refused(
    action: Action,
    run: () => PromiseLike<{ status: number; headers: Record<string, unknown> }>,
  ): Promise<void> {
    const log = captureLogs();
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const allow = await refuseEvents(server.pool, action);
    onTestFinished(allow);
    const rows = await eventsOf(async () => {
      const { status, headers } = await run();
      expect(status).toBe(500);
      expect(headers).not.toHaveProperty('set-cookie');
    });
    expect(rows).toEqual([]);
    expect(log.raw()).toEqual([]);
    expect(error).toHaveBeenCalledOnce();
  }

  it('a login starts no session', async () => {
    await refused('login.succeeded', () => login(browser, ada));
    expect(await sessionsOf(ada)).toEqual([]);
  });

  it.each(['logout', 'login.succeeded'] as const)(
    'a login leaves the session of somebody else open: %s',
    async action => {
      await login(browser, ada).expect(303);
      const before = await sessionsOf(ada);
      const eve = await addAccount(server);
      await refused(action, () => login(browser, eve));
      expect(await sessionsOf(ada)).toEqual(before);
      expect(await sessionsOf(eve)).toEqual([]);
      await browser.get('/login').expect(200, /You are signed in/);
    },
  );

  it('a new password does not replace the temporary one', async () => {
    const eve = await addAccount(server, { mustChangePassword: true });
    await login(browser, eve).expect(303);
    const before = await sessionsOf(eve);
    await refused('password.changed', () => changePassword(browser, NEW_PASSWORD));
    expect(await sessionsOf(eve)).toEqual(before);
    await login(openBrowser(server), eve).expect(303).expect('location', '/login/password');
  });

  it('a logout leaves the session open', async () => {
    await login(browser, ada).expect(303);
    await refused('logout', () => logout(browser));
    await browser.get('/login').expect(200, /You are signed in/);
  });

  it('a sign-in to an app makes no code', async () => {
    await login(browser, ada).expect(303);
    const location = await begin();
    await refused('app.sign-in', () => browser.get(location));
    expect(await codesOf(ada)).toEqual([]);
  });
});
