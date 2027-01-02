import { randomUUID } from 'node:crypto';
import { setTimeout } from 'node:timers/promises';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { Logger } from '@nestjs/common';
import type { Request, Response } from 'express';
import type { Pool, PoolClient } from 'pg';
import { afterAll, afterEach, beforeAll, describe, expect, it, onTestFinished, vi } from 'vitest';
import { addApp } from '../../test/apps.js';
import { type EventRow, eventsIn, refuseEvents } from '../../test/audit.js';
import { type Account, addAccount, type Browser, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { untilBlockedBy } from '../../test/locks.js';
import { captureLogs } from '../../test/logs.js';
import { setPassword } from '../../test/passwords.js';
import { usePgTestDb } from '../../test/test-db.js';
import { exchange, firstTokens, newCode, newScene, refresh } from '../../test/token-client.js';
import { createPool } from '../db/pool.js';
import { Pruner } from '../db/prune.js';
import { LoginQueue } from '../login/login-queue.interceptor.js';
import { UsersRepository } from '../users/users.repository.js';
import { AuditLog } from './audit-log.js';
import { withRequestAddress } from './request-address.js';

const db = usePgTestDb();
const ADDRESS = '10.9.8.5';
const WRONG = 'a wrong password';
const WEEK = 7 * 24 * 3_600_000;

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
  await addAccount(server, { isAdmin: true }); // without one, /login leads to /setup
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});
afterAll(() => server.close());

const open = () => openBrowser(server);
const nobody = () => ({ email: `${randomUUID()}@example.com`, password: WRONG });
const guess = ({ email }: Account, browser = open()) => login(browser, { email, password: WRONG });
const settled = ({ app }: TestServer = server) => app.get(AuditLog).settled();

/** The warnings that `run` leaves in the table, the oldest first. */
async function warningsOf(run: () => PromiseLike<unknown>, of = server): Promise<EventRow[]> {
  const earlier = await eventsIn(of.pool);
  await run();
  await settled(of);
  return (await eventsIn(of.pool))
    .slice(earlier.length)
    .filter(({ outcome }) => outcome === 'failed');
}

/** All of a warning but when and where. */
const warning = (action: string, reason: string, fields: Partial<EventRow> = {}) => ({
  ...{ id: expect.any(String), at: expect.any(Date), ip: expect.any(String) },
  ...{ action, outcome: 'failed', reason, actor_id: null, user_id: null, client_id: null },
  ...{ app_name: null, sid: null, details: null, ...fields },
});

/** What the line of a stored event has more than that of today. */
const storedAs = ({ at, ip, id }: EventRow) => ({ at: at.toISOString(), ip, auditId: id });

/** Nothing can be written to the table until `unlock`. */
async function lockTable(pool: Pool): Promise<{ holder: PoolClient; unlock(): Promise<void> }> {
  const holder = await pool.connect();
  await holder.query('BEGIN');
  await holder.query('LOCK TABLE audit_events IN EXCLUSIVE MODE');
  let locked = true;
  const unlock = async () => {
    if (!locked) return;
    locked = false;
    await holder.query('ROLLBACK');
    holder.release();
  };
  onTestFinished(unlock);
  return { holder, unlock };
}

describe('a failed login', () => {
  const passwords = () => server.app.get(PasswordService);
  /** Changes the account after its password was checked. */
  const during = (change: () => Promise<unknown>) =>
    vi.spyOn(passwords(), 'verifyAndRehash').mockImplementationOnce(async () => {
      await change();
      return { ok: true };
    });

  interface Case {
    temporary?: boolean;
    /** Whether the event has the user. */
    known: boolean;
    status: number;
    attempt(account: Account, browser: Browser): PromiseLike<{ status: number }>;
  }
  const CASES: Record<string, Case> = {
    unknown_user: { known: false, status: 401, attempt: (_, from) => login(from, nobody()) },
    wrong_password: { known: true, status: 401, attempt: guess },
    disabled: {
      known: true,
      status: 401,
      attempt: async (ada, from) => {
        await server.app.get(UsersRepository).setDisabled(ada.id, true);
        return login(from, ada);
      },
    },
    temporary_expired: {
      temporary: true,
      known: true,
      status: 401,
      attempt: (ada, from) => {
        vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + WEEK });
        return login(from, ada);
      },
    },
    account_changed: {
      known: true,
      status: 401,
      attempt: (ada, from) => {
        during(() => setPassword(server.pool, ada.id, 'one', false));
        during(() => setPassword(server.pool, ada.id, 'two', false));
        return login(from, ada);
      },
    },
    throttled: {
      known: true,
      status: 429,
      attempt: async (ada, from) => {
        for (let i = 0; i < 10; i++) await login(from, ada).expect(303);
        return guess(ada, from);
      },
    },
    busy: {
      known: false, // although it is the email of an account
      status: 503,
      attempt: async (ada, from) => {
        const queue = server.app.get(LoginQueue) as unknown as { logins: number };
        queue.logins += 50;
        try {
          return await guess(ada, from);
        } finally {
          queue.logins -= 50;
        }
      },
    },
  };

  it.each(Object.entries(CASES))(
    'leaves one event: %s',
    async (reason, { temporary, known, status, attempt }) => {
      const ada = await addAccount(server, { mustChangePassword: temporary === true });
      const browser = open().set('x-forwarded-for', ADDRESS);
      const log = captureLogs();
      const rows = await warningsOf(async () => {
        expect((await attempt(ada, browser)).status).toBe(status);
      });
      const user_id = known ? ada.id : null;
      expect(rows).toEqual([warning('login.failed', reason, { user_id, ip: ADDRESS })]);
      const lines = log.raw().filter(({ event }) => event === 'login.failed');
      expect(lines).toEqual([
        {
          ...{ event: 'login.failed', reason, ...(known && { userId: ada.id }) },
          ...(reason === 'throttled' && { limit: 'account-address' }),
          ...storedAs(rows[0]!),
        },
      ]);
      const kept = JSON.stringify([rows, log.lines()]);
      for (const typed of ['@example.com', WRONG, ada.password]) expect(kept).not.toContain(typed);
    },
  );
});

describe('a flood of failed logins', () => {
  const ANONYMOUS = ['unknown_user', 'throttled', 'busy'];
  let flooded: TestServer;
  beforeAll(async () => {
    flooded = await startServer();
    await addAccount(flooded, { isAdmin: true });
  });
  afterAll(() => flooded.close());

  it('stores 1,000 an hour and one that says so, logs them all, and answers alike', async () => {
    const ada = await addAccount(flooded);
    const audit = flooded.app.get(AuditLog);
    const log = captureLogs();
    const warnAll = () => {
      for (let i = 0; i < 1100; i++) {
        audit.warn({ action: 'login.failed', reason: ANONYMOUS[i % 3]! });
      }
    };
    const rows = await warningsOf(
      async () => withRequestAddress({ ip: ADDRESS } as Request, {} as Response, warnAll),
      flooded,
    );
    const of = (action: string) => rows.filter(row => row.action === action);
    expect(of('login.failed')).toHaveLength(1000);
    expect(new Set(of('login.failed').map(({ ip }) => ip))).toEqual(new Set([ADDRESS]));
    // Whoever came next may have nothing to do with the others.
    expect(of('login.failures-skipped')).toEqual([
      warning('login.failures-skipped', 'too_many', { ip: null }),
    ]);
    const lines = log.raw().filter(({ event }) => event === 'login.failed');
    expect(lines).toHaveLength(1100);
    const unstored = lines.filter(({ auditId }) => auditId === undefined);
    expect(unstored).toHaveLength(100);
    for (const { at } of unstored) expect(at).toBe(new Date(String(at)).toISOString());
    expect(log.raw().filter(({ event }) => event === 'login.failures-skipped')).toEqual([
      {
        ...{ event: 'login.failures-skipped', reason: 'too_many' },
        ...{ at: expect.any(String), auditId: of('login.failures-skipped')[0]!.id },
      },
    ]);

    // Past the limit: what comes after the limits of the account is still stored.
    const browser = openBrowser(flooded);
    const typed = nobody();
    const answers: { status: number; text: string; headers: string[] }[] = [];
    const later = await warningsOf(async () => {
      for (const { email } of [ada, typed]) {
        const { status, text, headers } = await login(browser, { email, password: WRONG });
        answers.push({
          status,
          text: text.replaceAll(email, 'EMAIL'),
          headers: Object.keys(headers).sort(),
        });
      }
    }, flooded);
    expect(later).toEqual([warning('login.failed', 'wrong_password', { user_id: ada.id })]);
    expect(answers[0]!.status).toBe(401);
    expect(answers[1]).toEqual(answers[0]);
  });
});

describe('something that was used comes back', () => {
  it.each([
    ['refresh.reused', 'reused'],
    ['code.replayed', 'replayed'],
  ])(
    'leaves one event a minute for its user and app, and a line each time: %s',
    async (...said) => {
      const [action, reason] = said;
      const log = captureLogs();
      const scene = await newScene(server, { name: 'Notes' });
      const comeBack =
        action === 'code.replayed'
          ? async () => {
              const code = await newCode(server, scene);
              await exchange(server, scene, code).expect(200);
              await exchange(server, scene, code).expect(400);
            }
          : async () => {
              // Of another family each time: the first reuse ends the whole family.
              const { refresh_token } = await firstTokens(server, scene);
              await refresh(server, scene, refresh_token).expect(200);
              await refresh(server, scene, refresh_token).expect(400);
            };
      const { userId, clientId } = scene.grant;
      const rows = await warningsOf(async () => {
        for (let i = 0; i < 3; i++) await comeBack();
      });
      const about = { user_id: userId, client_id: clientId, app_name: 'Notes' };
      expect(rows).toEqual([warning(action, reason, about)]);
      const line = { event: action, reason, userId, clientId };
      const unstored = { ...line, at: expect.any(String), ip: expect.any(String) };
      const lines = log.raw().filter(({ event }) => event === action);
      expect(lines).toHaveLength(3);
      expect(lines).toContainEqual({ ...line, ...storedAs(rows[0]!) });
      expect(lines.filter(({ auditId }) => auditId === undefined)).toEqual([unstored, unstored]);

      vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 60_000 });
      expect(await warningsOf(comeBack)).toEqual([warning(action, reason, about)]);
    },
  );
});

describe('a page of the console', () => {
  const sidOf = async ({ id }: Account): Promise<string> =>
    (await server.pool.query('SELECT sid FROM sso_sessions WHERE user_id = $1', [id])).rows[0].sid;

  it('refused to a user without the role leaves one event a minute, and a line each time', async () => {
    const [eve, browser] = [await addAccount(server), open()];
    await login(browser, eve).expect(303);
    const log = captureLogs();
    const rows = await warningsOf(async () => {
      await browser.get('/console').expect(403);
      await browser.get('/console/users').expect(403);
    });
    const who = { actor_id: eve.id, user_id: eve.id, sid: await sidOf(eve) };
    expect(rows).toEqual([warning('console.refused', 'not_allowed', who)]);
    const line = { event: 'console.refused', reason: 'not_allowed', userId: eve.id };
    expect(log.raw()).toHaveLength(2);
    expect(log.raw()).toEqual(
      expect.arrayContaining([
        { ...line, ...storedAs(rows[0]!) },
        { ...line, at: expect.any(String), ip: rows[0]!.ip },
      ]),
    );
  });

  it('for administrators, refused to an auditor, leaves one too', async () => {
    const [eve, browser] = [await addAccount(server, { isAuditor: true }), open()];
    await login(browser, eve).expect(303);
    const rows = await warningsOf(async () => {
      await browser.get('/console/keys').expect(403);
      await browser.post(`/console/users/${eve.id}/admin`).expect(403);
    });
    const who = { actor_id: eve.id, user_id: eve.id, sid: await sidOf(eve) };
    expect(rows).toEqual([warning('console.refused', 'not_allowed', who)]);
  });

  it('leaves none for an auditor who opens what they may', async () => {
    const [eve, browser] = [await addAccount(server, { isAuditor: true }), open()];
    await login(browser, eve).expect(303);
    const { clientId } = await addApp(server);
    const log = captureLogs();
    const rows = await warningsOf(async () => {
      await browser.get('/console').expect(303);
      for (const path of ['apps', `apps/${clientId}`, 'users', `users/${eve.id}`]) {
        await browser.get(`/console/${path}`).expect(200);
      }
    });
    expect(rows).toEqual([]);
    expect(log.raw()).toEqual([]);
  });

  it('leaves none for who is signed out, disabled, replacing a password, or an administrator', async () => {
    const admin = open();
    await login(admin, await addAccount(server, { isAdmin: true })).expect(303);
    const temporary = open();
    await login(temporary, await addAccount(server, { mustChangePassword: true })).expect(303);
    const [blocked, disabled] = [await addAccount(server), open()];
    await login(disabled, blocked).expect(303);
    // Not `setDisabled`, which ends the session: this is who is disabled at that moment.
    await server.pool.query('UPDATE users SET disabled = true WHERE id = $1', [blocked.id]);
    const log = captureLogs();
    const rows = await warningsOf(async () => {
      await admin.get('/console').expect(303).expect('location', '/console/apps');
      for (const browser of [open(), temporary, disabled]) {
        await browser.get('/console').expect(303).expect('location', '/login');
        await browser.post('/console/apps').expect(401);
      }
    });
    expect(rows).toEqual([]);
    expect(log.raw()).toEqual([]);
  });
});

describe('the answer', () => {
  it('does not wait for the table, and each event has the address of its own request', async () => {
    const ada = await addAccount(server);
    const addresses = ['10.9.7.1', '10.9.7.2', '10.9.7.3'];
    const { holder, unlock } = await lockTable(server.pool);
    const rows = await warningsOf(async () => {
      const start = Date.now();
      for (const address of addresses) {
        await guess(ada).set('x-forwarded-for', address).expect(401);
      }
      expect(Date.now() - start).toBeLessThan(5000); // Postgres ends a statement after 10 s
      // They still wait, one at a time: a flood must not take the connections of the answers.
      expect(await untilBlockedBy(server.pool, holder)).toHaveLength(1);
      await unlock();
    });
    expect(rows).toEqual(
      addresses.map(ip => warning('login.failed', 'wrong_password', { user_id: ada.id, ip })),
    );
  });

  it('stays the same when the table refuses the event, and two lines say so', async () => {
    const ada = await addAccount(server);
    const unhandled = vi.fn();
    process.on('unhandledRejection', unhandled);
    onTestFinished(() => void process.off('unhandledRejection', unhandled));
    const log = captureLogs();
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    onTestFinished(await refuseEvents(server.pool, 'login.failed'));
    const before = Date.now();
    const rows = await warningsOf(() =>
      guess(ada)
        .set('x-forwarded-for', ADDRESS)
        .expect(401, /is not correct/),
    );
    expect(rows).toEqual([]);
    const at = expect.any(String);
    expect(log.raw()).toEqual([
      { event: 'login.failed', reason: 'wrong_password', userId: ada.id, at, ip: ADDRESS },
    ]);
    const loggedAt = Date.parse(String(log.raw()[0]!.at));
    expect(loggedAt).toBeGreaterThanOrEqual(before);
    expect(loggedAt).toBeLessThanOrEqual(Date.now());
    expect(error.mock.calls).toEqual([['The audit table does not have login.failed (23514)']]);
    await new Promise(setImmediate);
    expect(unhandled).not.toHaveBeenCalled();
  });
});

describe('closing the server', () => {
  const reasonsIn = async (pool: Pool): Promise<(string | null)[]> =>
    (await eventsIn(pool)).filter(({ outcome }) => outcome === 'failed').map(row => row.reason);

  /** A server with a pool to look at its table, and to lock it, once its own has ended. */
  async function startOne() {
    // Without the pruning of the start, which on a slow machine still runs when the table is locked:
    // it would wait for that lock, and the pool for it.
    const pruning = vi.spyOn(Pruner.prototype, 'onApplicationBootstrap').mockReturnValue();
    const closing = await startServer().finally(() => pruning.mockRestore());
    captureLogs();
    const outside = createPool(String(closing.pool.options.connectionString));
    onTestFinished(() => outside.end());
    return { closing, outside };
  }

  it('writes what was warned about right before', async () => {
    const { closing, outside } = await startOne();
    const audit = closing.app.get(AuditLog);
    const reasons = ['wrong_password', 'busy', 'disabled'];
    for (const reason of reasons) audit.warn({ action: 'login.failed', reason });
    await closing.close();
    expect(closing.pool.ended).toBe(true);
    expect(await reasonsIn(outside)).toEqual(reasons);
  });

  it('writes what requests that were still under way warned about', async () => {
    const { closing, outside } = await startOne();
    const accounts = [await addAccount(closing), await addAccount(closing)];
    const gate = Promise.withResolvers<void>();
    onTestFinished(() => gate.resolve());
    const hash = vi
      .spyOn(closing.app.get(PasswordService), 'verifyAndRehash')
      .mockImplementation(async () => {
        await gate.promise;
        return { ok: false };
      });
    const answers = Promise.all(
      accounts.map(async account => (await guess(account, openBrowser(closing))).status),
    );
    await vi.waitFor(() => expect(hash).toHaveBeenCalledTimes(2));
    const { holder, unlock } = await lockTable(outside);
    const closed = closing.close();
    const http = closing.app.getHttpServer();
    await vi.waitFor(() => expect(http.listening).toBe(false)); // the earlier hooks are over
    gate.resolve();
    expect(await answers).toEqual([401, 401]);
    await untilBlockedBy(outside, holder);
    await setTimeout(300); // enough for the pool to end, if it did not wait for the second one
    await unlock();
    await closed;
    expect(closing.pool.ended).toBe(true);
    expect(await reasonsIn(outside)).toEqual(['wrong_password', 'wrong_password']);
  });

  const MAY_NOT = ['The audit table may not have login.failed (closing)'];
  const DOES_NOT = ['The audit table does not have login.failed (closing)'];

  it('takes 3 seconds more at most when the table does not answer, and logs each event once', async () => {
    const { closing, outside } = await startOne();
    const log = captureLogs();
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const { holder, unlock } = await lockTable(outside);
    const audit = closing.app.get(AuditLog);
    const reasons = ['wrong_password', 'busy', 'disabled'];
    for (const reason of reasons) audit.warn({ action: 'login.failed', reason });
    await untilBlockedBy(outside, holder);
    const start = Date.now();
    await closing.close(); // with its pool, which waits for the connection of the insert
    const tookMs = Date.now() - start;
    expect(tookMs).toBeGreaterThanOrEqual(2900);
    expect(tookMs).toBeLessThan(6000); // Postgres would end the insert after 10 s
    expect(closing.pool.ended).toBe(true);
    const expectOnce = () => {
      expect(log.raw().map(({ reason }) => reason)).toEqual(reasons);
      for (const line of log.raw()) expect(line).not.toHaveProperty('auditId');
      expect(error.mock.calls).toEqual([MAY_NOT, DOES_NOT, DOES_NOT]);
    };
    expectOnce();
    await unlock();
    await audit.settled();
    expectOnce();
  });

  it('logs at once what is warned about after that', async () => {
    const pool = await db.freshPool();
    const audit = new AuditLog(pool);
    await audit.onApplicationShutdown();
    const log = captureLogs();
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    audit.warn({ action: 'login.failed', reason: 'wrong_password' });
    expect(log.raw()).toHaveLength(1);
    expect(error.mock.calls).toEqual([DOES_NOT]);
    await audit.settled();
    expect(await eventsIn(pool)).toEqual([]);
  });
});

describe('a warning', () => {
  it('says that the table may have the event when nobody knows', async () => {
    const url = await db.freshUrl({ query_timeout: '300' });
    const [pool, outside] = [await db.freshPool(url), await db.freshPool(url)];
    const audit = new AuditLog(pool);
    captureLogs();
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const { unlock } = await lockTable(outside);
    audit.warn({ action: 'login.failed', reason: 'wrong_password' });
    await audit.settled();
    await unlock();
    expect(error.mock.calls).toEqual([['The audit table may not have login.failed (no code)']]);
  });

  it('that is written once a minute is written the next time when it could not be', async () => {
    const pool = await db.freshPool();
    const audit = new AuditLog(pool);
    captureLogs();
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const refused = async () => {
      audit.warn({ action: 'console.refused', reason: 'not_allowed' });
      await audit.settled();
      return (await eventsIn(pool)).length;
    };
    const accept = await refuseEvents(pool, 'console.refused');
    expect(await refused()).toBe(0);
    await accept();
    expect(await refused()).toBe(1);
    expect(await refused()).toBe(1);
    expect(error).toHaveBeenCalledOnce();
  });

  it('is still recorded after one whose line could not be logged', async () => {
    const pool = await db.freshPool();
    const audit = new AuditLog(pool);
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => {});
    log.mockImplementationOnce(() => {
      throw new Error('no space left');
    });
    for (let i = 0; i < 2; i++) audit.warn({ action: 'login.failed', reason: 'wrong_password' });
    await audit.settled();
    audit.warn({ action: 'login.failed', reason: 'wrong_password' });
    await audit.settled();
    expect(await eventsIn(pool)).toHaveLength(3);
    expect(log).toHaveBeenCalledTimes(3);
    expect(error).not.toHaveBeenCalled(); // the table has all of them
  });
});

it('keeps 2,000 waiting at most: the log has the rest at once', async () => {
  const pool = await db.freshPool();
  const audit = new AuditLog(pool);
  const log = captureLogs();
  const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
  const { unlock } = await lockTable(pool);
  for (let i = 0; i < 2003; i++) audit.warn({ action: 'login.failed', reason: 'wrong_password' });
  const lost = ['The audit table does not have login.failed (too many waiting)'];
  expect(error.mock.calls).toEqual([lost, lost, lost]);
  expect(log.raw()).toHaveLength(3);
  const refused = { action: 'console.refused', reason: 'not_allowed' } as const;
  audit.warn(refused);
  await unlock();
  await audit.settled();
  expect(await eventsIn(pool)).toHaveLength(2000);
  expect(log.raw()).toHaveLength(2004);
  audit.warn(refused); // there is room again, and the one before did not use up its minute
  await audit.settled();
  expect(await eventsIn(pool)).toHaveLength(2001);
});
