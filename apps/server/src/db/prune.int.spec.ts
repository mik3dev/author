import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import { setTimeout as sleep } from 'node:timers/promises';
import type { SessionData } from '@mik3dev/nestjs-auth';
import { Logger } from '@nestjs/common';
import type { Pool, PoolClient, QueryConfig } from 'pg';
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  type MockInstance,
  onTestFinished,
  vi,
} from 'vitest';
import { addEvent, eventsIn } from '../../test/audit.js';
import { untilBlockedBy } from '../../test/locks.js';
import { testConfig } from '../../test/test-config.js';
import { usePgTestDb } from '../../test/test-db.js';
import { AuditLog } from '../audit/audit-log.js';
import { createApp } from '../create-app.js';
import { SsoService } from '../sso/sso.service.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import { prune, Pruner } from './prune.js';

const db = usePgTestDb();
const NOW = 1_800_000_000_000;
const MAX_SEC = 1000;
const LONG_AGO = NOW - MAX_SEC * 1000;
const FIVE_MINUTES = 5 * 60_000;
const HOUR = 60 * 60_000;

let pool: Pool;
let errors: MockInstance<Logger['error']>;
let logs: MockInstance<Logger['log']>;
beforeAll(async () => {
  pool = await db.freshPool();
  await pool.query(
    `INSERT INTO users (id, email, name, password_hash)
     VALUES ($1, 'a@example.test', 'A', 'h'), ($2, 'b@example.test', 'B', 'h')`,
    [USER, OTHER_USER],
  );
  await pool.query(`INSERT INTO apps (client_id, name, type) VALUES ('app', 'App', 'public')`);
});
beforeEach(async () => {
  await pool.query(`TRUNCATE ${Object.keys(TABLES).join(', ')}`);
  errors = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
  logs = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => {}); // each login logs a line
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const [USER, OTHER_USER] = [randomUUID(), randomUUID()];
/** What `prune` needs of a connection. */
const clientOf = (run: (statement: string | QueryConfig) => Promise<void>) => {
  const nothing = (): void => undefined;
  const query = async (statement: string | QueryConfig) => {
    await run(statement);
    // `inTransaction` reads what COMMIT answered, and `pruneAudit` whether it got the lock.
    return { command: 'COMMIT', rows: [{ mine: true }] };
  };
  return { query, on: nothing, off: nothing, release: nothing };
};
type Row = Record<string, unknown>;

const sessionOf = (loginId: string | undefined): SessionData => ({
  subject: USER,
  amr: ['pwd'],
  authTimeSec: 1,
  clientId: undefined,
  audience: undefined,
  loginId,
  claims: {},
});

/** Each table with its key and the columns that a row needs, besides those that a test is about. */
const TABLES: Record<string, { key: string; row: (key: string) => Row }> = {
  authorization_requests: { key: 'id', row: id => ({ id, request: '{}', created_at_ms: 1 }) },
  sso_sessions: {
    key: 'sid',
    row: sid => ({
      sid,
      browser_id: sid,
      cookie_hash: sid,
      user_id: USER,
      auth_time_ms: 1,
      amr: ['pwd'],
    }),
  },
  authorization_codes: {
    key: 'code_hash',
    row: code_hash => ({
      code_hash,
      client_id: 'app',
      redirect_uri: 'https://app.test/cb',
      code_challenge: 'x',
      scope: ['openid'],
      user_id: USER,
      sid: randomUUID(),
      auth_time_ms: 1,
      amr: ['pwd'],
    }),
  },
  refresh_tokens: {
    key: 'token_hash',
    row: token_hash => ({ token_hash, family_id: randomUUID(), subject: USER }),
  },
  revoked_families: { key: 'family_id', row: family_id => ({ family_id }) },
  revoked_jtis: { key: 'jti', row: jti => ({ jti }) },
};

async function add(table: string, columns: Row): Promise<string> {
  const { key, row } = TABLES[table]!;
  const all = { ...row(randomUUID()), ...columns };
  const names = Object.keys(all);
  await pool.query(
    `INSERT INTO ${table} (${names.join(', ')}) VALUES (${names.map((_, i) => `$${i + 1}`).join(', ')})`,
    Object.values(all),
  );
  return String(all[key]);
}
const keysOf = async (table: string): Promise<string[]> =>
  (await pool.query(`SELECT ${TABLES[table]!.key} AS key FROM ${table}`)).rows.map(row => row.key);
const run = (now = NOW) => prune(pool, now, MAX_SEC);

/** A code whose exchange is over, if it ever ended. */
const USED = { expires_at: 1, used_at: NOW - FIVE_MINUTES };

/** What makes a row of each table one to delete. */
const DUE: [string, Row][] = [
  ['authorization_requests', { expires_at: NOW }],
  ['sso_sessions', { expires_at: NOW }],
  ['authorization_codes', { expires_at: NOW }],
  ['refresh_tokens', { expires_at: NOW - FIVE_MINUTES }],
  ['revoked_families', { revoked_at: LONG_AGO }],
  ['revoked_jtis', { expires_at: NOW }],
];

describe('prune', () => {
  it.each<[string, string, Row, 'kept' | 'deleted']>([
    ...DUE.map(([table, row]): [string, string, Row, 'deleted'] => [table, 'due', row, 'deleted']),
    ['authorization_requests', 'live', { expires_at: NOW + 1 }, 'kept'],
    ['sso_sessions', 'live', { expires_at: NOW + 1 }, 'kept'],
    ['revoked_jtis', 'live', { expires_at: NOW + 1 }, 'kept'],
    ['authorization_codes', 'live', { expires_at: NOW + 1 }, 'kept'],
    ['authorization_codes', 'used just now', { ...USED, used_at: NOW - FIVE_MINUTES + 1 }, 'kept'],
    ['authorization_codes', 'used 5 minutes ago', USED, 'deleted'],
    ['authorization_codes', 'access live', { ...USED, access_expires_at: NOW + 1 }, 'kept'],
    ['authorization_codes', 'access expired', { ...USED, access_expires_at: NOW }, 'deleted'],
    ['refresh_tokens', 'live', { expires_at: NOW + 1 }, 'kept'],
    ['refresh_tokens', 'used, but not expired', { expires_at: NOW + 1, consumed_at: 1 }, 'kept'],
    ['refresh_tokens', 'expired just now', { expires_at: NOW - FIVE_MINUTES + 1 }, 'kept'],
    [
      'refresh_tokens',
      'used, expired 5 minutes ago',
      { expires_at: NOW - FIVE_MINUTES, consumed_at: 1 },
      'deleted',
    ],
    ['revoked_families', 'recent', { revoked_at: LONG_AGO + 1 }, 'kept'],
  ])('%s, %s: %s', async (table, _, row, outcome) => {
    const key = await add(table, row);
    await run();
    expect(await keysOf(table)).toEqual(outcome === 'kept' ? [key] : []);
    expect(errors).not.toHaveBeenCalled();
  });

  it.each<[string, Row]>([
    ['revoked_families', { revoked_at: 1 }],
    ['authorization_codes', { ...USED, access_expires_at: 1 }],
  ])(
    '%s: keeps one while a token of its family is left, and then no longer',
    async (table, row) => {
      const family_id = randomUUID();
      const key = await add(table, { ...row, family_id });
      await add('refresh_tokens', { family_id, expires_at: NOW + 1, consumed_at: 1 });
      await run();
      expect(await keysOf(table)).toEqual([key]);
      await run(NOW + 1 + FIVE_MINUTES); // the token and the other row in one run
      expect(await keysOf('refresh_tokens')).toEqual([]);
      expect(await keysOf(table)).toEqual([]);
    },
  );

  // A used one that comes back ends its family, however old it is: a thief may have the last one.
  it('keeps the used tokens of a family as long as its last one, and no longer', async () => {
    const family_id = randomUUID();
    for (const expires_at of [1, 2]) {
      await add('refresh_tokens', { family_id, expires_at, consumed_at: 1 });
    }
    await add('refresh_tokens', { family_id, expires_at: NOW });
    await add('refresh_tokens', { expires_at: 1, consumed_at: 1 }); // of another family
    await run(NOW + FIVE_MINUTES - 1);
    expect(await keysOf('refresh_tokens')).toHaveLength(3);
    await run(NOW + FIVE_MINUTES);
    expect(await keysOf('refresh_tokens')).toEqual([]);
  });

  it('leaves a refresh that is under way within reach of "revoke everything"', async () => {
    const store = new PgRefreshTokenStore(pool, new AuditLog(pool));
    const session = sessionOf(undefined);
    const token = { familyId: 'f', familyExpiresAt: NOW + HOUR, session };
    await store.save({ ...token, tokenHash: 'old', expiresAt: NOW });
    expect((await store.consume('old', NOW - 1)).status).toBe('ok');
    await run();
    await store.revokeSubject(USER);
    await store.save({ ...token, tokenHash: 'new', expiresAt: NOW + HOUR });
    expect(await store.consume('new', NOW)).toEqual({ status: 'invalid' });
  });
});

describe('prune and a session that expired', () => {
  /** A browser that is still open the next day: its session has expired, its refresh token not. */
  async function nextDay() {
    const store = new PgRefreshTokenStore(pool, new AuditLog(pool));
    const sso = new SsoService(pool, testConfig('postgres://unused'), store);
    const { session, cookieValue } = await sso.start(USER, { passwordHash: 'h' });
    const expiresAt = Date.now() + HOUR;
    await store.save({
      tokenHash: 'yesterday',
      familyId: 'f',
      expiresAt,
      session: sessionOf(session.sid),
    });
    await pool.query('UPDATE sso_sessions SET expires_at = 1');
    await run(Date.now());
    const revoked = () => keysOf('revoked_families');
    const refresh = async () => (await store.consume('yesterday', Date.now())).status;
    return { sso, sid: session.sid, previous: cookieValue, expiresAt, revoked, refresh };
  }

  it('lets a logout reach what the same user got before signing in again', async () => {
    const { sso, sid, previous, revoked, refresh } = await nextDay();
    const { session, cookieValue } = await sso.start(USER, { passwordHash: 'h', previous });
    expect(session.sid).toBe(sid);
    expect(await revoked()).toEqual([]);
    await sso.end(cookieValue);
    expect(await refresh()).toBe('invalid');
  });

  it('lets the login of another user end what the first one got', async () => {
    const { sso, previous, revoked, refresh } = await nextDay();
    expect(await revoked()).toEqual([]);
    await sso.start(OTHER_USER, { passwordHash: 'h', previous });
    expect(await refresh()).toBe('invalid');
  });

  // The login form was sent twice: the browser may have the cookie of the other session.
  it('keeps the other sessions of the same browser with it', async () => {
    const { sso, previous, revoked } = await nextDay();
    const both = [
      await sso.start(USER, { passwordHash: 'h', previous }),
      await sso.start(USER, { passwordHash: 'h', previous }),
    ];
    await pool.query('UPDATE sso_sessions SET expires_at = 1');
    await run(Date.now());
    await sso.end(both[1]!.cookieValue);
    expect(await revoked()).toEqual(['f']);
    expect(await keysOf('sso_sessions')).toEqual([]);
  });

  it('keeps it while a refresh is between its two tokens', async () => {
    const { sid, refresh } = await nextDay();
    expect(await refresh()).toBe('ok'); // used, and the new one not stored yet
    await pool.query('UPDATE refresh_tokens SET expires_at = consumed_at + 1'); // right after
    await run(Date.now() + 1000);
    expect(await keysOf('sso_sessions')).toEqual([sid]);
  });

  it('deletes it with the last of its refresh tokens, in one run', async () => {
    const { sid, expiresAt } = await nextDay();
    // The older ones of a family do not keep it any longer.
    await add('refresh_tokens', { family_id: 'f', expires_at: 1, consumed_at: 1, sid });
    await run(expiresAt + FIVE_MINUTES - 1);
    expect(await keysOf('refresh_tokens')).toHaveLength(2);
    expect(await keysOf('sso_sessions')).toEqual([sid]);
    await run(expiresAt + FIVE_MINUTES);
    expect(await keysOf('refresh_tokens')).toEqual([]);
    expect(await keysOf('sso_sessions')).toEqual([]);
  });

  it('deletes one that never had any, also a restricted one', async () => {
    await add('sso_sessions', { expires_at: NOW });
    await add('sso_sessions', { expires_at: NOW, restricted: true, credential_hash: 'x' });
    await run();
    expect(await keysOf('sso_sessions')).toEqual([]);
  });
});

describe('prune next to other transactions', () => {
  // The weakest lock of all, and still one that a DELETE waits for.
  it.each(DUE)('%s: neither waits for a locked row nor deletes it', async (table, row) => {
    const [locked] = [await add(table, row), await add(table, row)];
    const other = await pool.connect();
    try {
      await other.query('BEGIN');
      await other.query(`SELECT FROM ${table} WHERE ${TABLES[table]!.key} = $1 FOR KEY SHARE`, [
        locked,
      ]);
      await run();
      expect(await keysOf(table)).toEqual([locked]);
      await other.query('COMMIT');
    } finally {
      other.release(true);
    }
    await run();
    expect(await keysOf(table)).toEqual([]);
    expect(errors).not.toHaveBeenCalled();
  });

  it('works for two servers at once', async () => {
    await pool.query(
      `INSERT INTO refresh_tokens (token_hash, family_id, subject, expires_at)
       SELECT i, i, 'x', $1 FROM generate_series(1, 3000) i`,
      [NOW - FIVE_MINUTES],
    );
    await pool.query(
      `INSERT INTO revoked_families (family_id, revoked_at)
       SELECT i, 1 FROM generate_series(1, 3000) i`,
    );
    await Promise.all([run(), run(), run()]);
    await run();
    expect(await keysOf('refresh_tokens')).toEqual([]);
    expect(await keysOf('revoked_families')).toEqual([]);
    expect(errors).not.toHaveBeenCalled();
  });
});

describe('prune when a statement fails', () => {
  it('is not a failure that a big table takes longer than other queries may', async () => {
    const other = await db.freshPool(
      await db.freshUrl({ statement_timeout: '200', query_timeout: '300' }),
    );
    await other.query(
      `CREATE FUNCTION slow() RETURNS trigger LANGUAGE plpgsql
         AS 'BEGIN PERFORM pg_sleep(0.5); RETURN OLD; END'`,
    );
    await other.query(
      'CREATE TRIGGER slow BEFORE DELETE ON revoked_jtis FOR EACH ROW EXECUTE FUNCTION slow()',
    );
    await other.query('INSERT INTO revoked_jtis VALUES ($1, 1)', ['old']);
    await prune(other, NOW, MAX_SEC);
    expect(errors).not.toHaveBeenCalled();
    expect((await other.query('SELECT FROM revoked_jtis')).rowCount).toBe(0);
  });

  it('logs the table and the code, and goes on with the others', async () => {
    const other = await db.freshPool();
    await other.query('ALTER TABLE authorization_requests RENAME TO elsewhere');
    await other.query('INSERT INTO revoked_jtis VALUES ($1, 1)', ['a-secret-value']);
    await prune(other, NOW, MAX_SEC);
    expect(errors.mock.calls).toEqual([['Pruning authorization_requests failed (42P01)']]);
    expect((await other.query('SELECT FROM revoked_jtis')).rowCount).toBe(0);
  });

  it('does not throw when there is no database, nor repeat what the error says', async () => {
    const connect = vi.fn().mockRejectedValue(new Error('host db.internal'));
    await prune({ connect } as unknown as Pool, NOW, MAX_SEC);
    expect(connect).toHaveBeenCalledTimes(DUE.length);
    expect(errors.mock.calls.flat().sort()).toEqual(
      Object.keys(TABLES)
        .map(table => `Pruning ${table} failed (no code)`)
        .sort(),
    );
  });
});

describe('the cost of prune', () => {
  const MANY = 'FROM generate_series(1, 20000) i';
  const fill = {
    codes: (expiresAt: number, usedAt: number | null) =>
      pool.query(
        `INSERT INTO authorization_codes (code_hash, client_id, redirect_uri, code_challenge, scope,
           user_id, sid, auth_time_ms, amr, expires_at, used_at, access_expires_at, family_id)
         SELECT i, 'app', 'x', 'x', '{openid}', $1, gen_random_uuid(), 1, '{pwd}', $2, $3, $3, i
           ${MANY}`,
        [USER, expiresAt, usedAt],
      ),
    sessions: (expiresAt: number) =>
      pool.query(
        `INSERT INTO sso_sessions
           (sid, browser_id, cookie_hash, user_id, auth_time_ms, amr, expires_at)
         SELECT gen_random_uuid(), gen_random_uuid(), i, $1, 1, '{pwd}', $2 ${MANY}`,
        [USER, expiresAt],
      ),
    /** One for each code and session. With an older one, `expired`, the family of each has two. */
    tokens: (expired: number[] = []) =>
      pool.query(
        `INSERT INTO refresh_tokens (token_hash, family_id, subject, expires_at, consumed_at, sid)
         SELECT i || '-' || expires_at, i, 'x', expires_at, 1, sid
           FROM (SELECT row_number() OVER () AS i, sid FROM sso_sessions) s,
                unnest($1::float8[]) AS expires_at`,
        [[NOW + 1, ...expired]],
      ),
  };

  /** How Postgres runs each statement, once the tables are filled. */
  async function plans(): Promise<string[]> {
    for (const [table, row] of DUE) await add(table, row);
    await pool.query(`ANALYZE ${Object.keys(TABLES).join(', ')}`);
    const statements: QueryConfig[] = [];
    const query = async (statement: string | QueryConfig): Promise<void> => {
      if (typeof statement !== 'string') statements.push(statement); // BEGIN and the like are text
    };
    const recorder = { connect: async () => clientOf(query) };
    await prune(recorder as unknown as Pool, NOW, MAX_SEC);
    expect(statements).toHaveLength(DUE.length);
    const found: string[] = [];
    for (const { text, values } of statements) {
      const { rows } = await pool.query(`EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) ${text}`, values);
      found.push(rows.map(row => row['QUERY PLAN']).join('\n'));
    }
    return found;
  }

  it('reads no whole table when nearly all of it is live', async () => {
    await fill.codes(NOW + 1, null);
    await fill.sessions(NOW + 1);
    await fill.tokens();
    await pool.query(`INSERT INTO revoked_families SELECT i, ${LONG_AGO} + i ${MANY}`);
    await pool.query(`INSERT INTO revoked_jtis SELECT i, ${NOW} + i ${MANY}`);
    await pool.query(`INSERT INTO authorization_requests SELECT i, '{}', 1, ${NOW} + i ${MANY}`);
    for (const plan of await plans()) {
      expect(plan).toMatch(/Index/);
      expect(plan).not.toMatch(/Seq Scan/);
    }
  });

  it('reads a table once at most when nearly all of it is over but has to stay', async () => {
    await fill.codes(1, 1);
    await fill.sessions(1);
    await fill.tokens([1]);
    for (const plan of await plans()) {
      expect(plan).not.toMatch(/SubPlan/); // once for each row
      expect(plan).not.toMatch(/Seq Scan.*loops=(?!1\))/);
    }
    expect(await keysOf('authorization_codes')).toHaveLength(20_000);
    expect(await keysOf('sso_sessions')).toHaveLength(20_000);
    expect(await keysOf('refresh_tokens')).toHaveLength(40_000);
  });
});

describe('Pruner', () => {
  const config = testConfig('postgres://unused');
  const EVERY_TABLE = [...DUE.map(([table]) => table), 'audit_events'].sort();
  /** A database that answers when the test says so, and what it was asked to delete from. */
  function slowPool() {
    const asked: string[] = [];
    const waiting: (() => void)[] = [];
    const client = clientOf(async statement => {
      if (typeof statement === 'string') return; // BEGIN and the like
      asked.push(/DELETE FROM (\w+)/.exec(statement.text)![1]!);
      await new Promise<void>(resolve => waiting.push(resolve));
    });
    /** Answers `times` deletions: what they were from. */
    const answer = async (times: number) => {
      for (let i = 0; i < times; i++) {
        while (waiting.length === 0) await sleep(1); // not vi.waitFor: it moves the fake clock
        waiting.shift()!();
      }
      await sleep(1); // for the next one, if there is one
      return asked.splice(0).sort();
    };
    return { answer, pool: { connect: async () => client } as unknown as Pool };
  }

  /** A pruner whose first run is over. */
  async function started() {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const { answer, pool: slow } = slowPool();
    const pruner = new Pruner(slow, config);
    pruner.onApplicationBootstrap();
    expect(await answer(EVERY_TABLE.length)).toEqual(EVERY_TABLE);
    return { pruner, answer };
  }

  it('prunes at the start, the authorization requests every 5 minutes, and the rest every hour', async () => {
    const { pruner, answer } = await started();
    for (let hour = 0; hour < 2; hour++) {
      for (let run = 1; run < 12; run++) {
        vi.advanceTimersByTime(FIVE_MINUTES - 1);
        expect(await answer(0)).toEqual([]);
        vi.advanceTimersByTime(1);
        expect(await answer(1)).toEqual(['authorization_requests']);
      }
      vi.advanceTimersByTime(FIVE_MINUTES);
      expect(await answer(EVERY_TABLE.length)).toEqual(EVERY_TABLE);
    }
    pruner.onModuleDestroy();
    vi.advanceTimersByTime(3 * HOUR);
    expect(await answer(0)).toEqual([]);
    expect(errors).not.toHaveBeenCalled();
  });

  it('runs one at a time, and makes up for the hour that a slow one took', async () => {
    const { pruner, answer } = await started();
    vi.advanceTimersByTime(HOUR - FIVE_MINUTES); // the first of these runs is still going on
    vi.advanceTimersByTime(FIVE_MINUTES); // and at the hour too
    expect(await answer(1)).toEqual(['authorization_requests']);
    vi.advanceTimersByTime(FIVE_MINUTES);
    expect(await answer(EVERY_TABLE.length)).toEqual(EVERY_TABLE);
    vi.advanceTimersByTime(FIVE_MINUTES);
    expect(await answer(1)).toEqual(['authorization_requests']);
    pruner.onModuleDestroy();
  });

  it('does not keep the process alive', async () => {
    const timer = vi.spyOn(globalThis, 'setInterval');
    const connect = async () => clientOf(async () => undefined);
    const pruner = new Pruner({ connect } as unknown as Pool, config);
    pruner.onApplicationBootstrap();
    expect((timer.mock.results[0]!.value as NodeJS.Timeout).hasRef()).toBe(false);
    pruner.onModuleDestroy();
  });

  describe('and the audit events', () => {
    const DAY = 24 * HOUR;
    /** On a database of its own. `tick` is the next run, and `over` when that is done. */
    async function withEvents(...ages: number[]) {
      vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
      const own = await db.freshPool();
      const add = (days: number) => addEvent(own, { at: new Date(Date.now() - days * DAY) });
      for (const age of ages) await add(age);
      const pruner = new Pruner(own, config);
      const over = async () => (pruner as unknown as { running?: Promise<void> }).running;
      onTestFinished(() => pruner.onModuleDestroy());
      const tick = async (): Promise<void> => {
        vi.advanceTimersByTime(FIVE_MINUTES);
        await over();
      };
      const start = async (): Promise<void> => {
        pruner.onApplicationBootstrap();
        await over();
      };
      const left = async (): Promise<number> => (await eventsIn(own)).length;
      return { own, start, tick, add, left };
    }
    const lines = (): unknown[] => logs.mock.calls.map(([line]) => line);

    it('deletes them in a full run only, and logs how many', async () => {
      const { start, tick, add, left } = await withEvents(600, 551, 549);
      await start();
      expect(await left()).toBe(1);
      expect(lines()).toEqual(['Pruned 2 audit events']);
      await add(600);
      for (let run = 1; run < 12; run++) await tick();
      expect(await left()).toBe(2);
      expect(lines()).toHaveLength(1);
      await tick();
      expect(await left()).toBe(1);
      expect(lines()).toEqual(['Pruned 2 audit events', 'Pruned 1 audit event']);
      expect(errors).not.toHaveBeenCalled();
    });

    it('logs nothing when there were none', async () => {
      const { start, left } = await withEvents(549);
      await start();
      expect(await left()).toBe(1);
      expect(lines()).toEqual([]);
      expect(errors).not.toHaveBeenCalled();
    });

    it('logs the code when it fails, with the other tables done, and tries again', async () => {
      const { own, start, tick, left } = await withEvents(600);
      await own.query('INSERT INTO revoked_jtis VALUES ($1, 1)', ['old']);
      await own.query('ALTER TABLE audit_events RENAME TO elsewhere');
      await start();
      expect(errors.mock.calls).toEqual([['Pruning audit_events failed (42P01)']]);
      expect((await own.query('SELECT FROM revoked_jtis')).rowCount).toBe(0);
      expect(lines()).toEqual([]);
      await own.query('ALTER TABLE elsewhere RENAME TO audit_events');
      for (let run = 1; run <= 12; run++) await tick();
      expect(await left()).toBe(0);
      expect(lines()).toEqual(['Pruned 1 audit event']);
    });

    it('goes on with them when another table fails', async () => {
      const { own, start, left } = await withEvents(600);
      await own.query('ALTER TABLE revoked_jtis RENAME TO elsewhere');
      await start();
      expect(errors.mock.calls).toEqual([['Pruning revoked_jtis failed (42P01)']]);
      expect(await left()).toBe(0);
    });
  });
});

describe('a server', () => {
  /** On a migrated database, with something that holds up its first prune. */
  async function heldUp(during: (holder: PoolClient, url: string) => Promise<void>) {
    const url = await db.freshUrl();
    const other = await db.freshPool(url);
    await other.query('INSERT INTO revoked_jtis VALUES ($1, 1)', ['old']);
    await other.query('INSERT INTO revoked_families VALUES ($1, 1)', ['old']);
    await addEvent(other, { at: new Date(1) });
    const holder = await other.connect();
    try {
      await holder.query('BEGIN');
      await holder.query('LOCK TABLE revoked_jtis');
      await during(holder, url);
    } finally {
      holder.release(true);
    }
    return other;
  }

  it('neither starts nor stops serving only after a prune, and lets its last table finish', async () => {
    const order: string[] = [];
    const other = await heldUp(async (holder, url) => {
      const app = await createApp(testConfig(url), { logger: false });
      await app.listen(0, '127.0.0.1');
      await untilBlockedBy(pool, holder);
      const closed = app.close().then(() => order.push('closed'));
      await vi.waitFor(() => {
        expect((app.getHttpServer() as Server).listening).toBe(false);
      });
      await sleep(50);
      order.push('released');
      await holder.query('COMMIT');
      await closed;
    });
    expect(order).toEqual(['released', 'closed']);
    expect(errors).not.toHaveBeenCalled(); // the pool was still open
    expect((await other.query('SELECT FROM revoked_jtis')).rowCount).toBe(0);
    expect((await other.query('SELECT FROM revoked_families')).rowCount).toBe(1); // the next start's
    expect(await eventsIn(other)).toHaveLength(1);
  });
});
