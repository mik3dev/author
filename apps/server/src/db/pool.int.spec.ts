import { randomUUID } from 'node:crypto';
import { Logger } from '@nestjs/common';
import type { Pool, QueryConfig } from 'pg';
import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { addApp, authorizeUrl } from '../../test/apps.js';
import { startServer } from '../../test/harness.js';
import { silenceNextReply } from '../../test/lost-commit.js';
import { usePgTestDb } from '../../test/test-db.js';
import { postToken } from '../../test/token-client.js';
import { afterCommit, changeMany, createPool, inTransaction } from './pool.js';

const db = usePgTestDb();
afterEach(() => vi.restoreAllMocks());

const SLOW = 'SELECT pg_sleep(1)';
const pidOf = async (pool: Pool): Promise<unknown> =>
  (await pool.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;

describe('the limit of a query', () => {
  it('is 10 seconds in Postgres, and a little more here', async () => {
    const pool = createPool(await db.freshUrl());
    expect((await pool.query('SHOW statement_timeout')).rows).toEqual([
      { statement_timeout: '10s' },
    ]);
    expect(pool.options.query_timeout).toBe(11_000);
    await pool.end();
  });

  it.each<[string, (pool: Pool) => Promise<unknown>]>([
    ['a query of the pool', pool => pool.query(SLOW)],
    ['a query in a transaction', pool => inTransaction(pool, client => client.query(SLOW))],
  ])('lets Postgres end %s first', async (_, run) => {
    const pool = createPool(await db.freshUrl({ statement_timeout: '200' }));
    await expect(run(pool)).rejects.toMatchObject({ code: '57014' }); // query_canceled
    expect(pool.totalCount).toBe(0);
    expect(await pidOf(pool)).toEqual(expect.any(Number));
    await pool.end();
  });

  // 0 is no way to have no limit: `pg` takes it for "not set".
  const zero: QueryConfig & { query_timeout: number } = { text: SLOW, query_timeout: 0 };
  it.each<[string, (pool: Pool) => Promise<unknown>]>([
    ['a query of the pool', pool => pool.query(SLOW)],
    ['a query that asks for a limit of 0', pool => pool.query(zero)],
    ['a query in a transaction', pool => inTransaction(pool, client => client.query(SLOW))],
    [
      'a COMMIT',
      pool => {
        silenceNextReply(pool, 'COMMIT');
        return inTransaction(pool, client => client.query('SELECT 1'));
      },
    ],
  ])('ends %s without a reply, and its connection', async (_, run) => {
    const pool = createPool(await db.freshUrl({ query_timeout: '200' }));
    const before = await pidOf(pool);
    const started = Date.now();
    await expect(run(pool)).rejects.toThrow('Query read timeout');
    expect(Date.now() - started).toBeLessThan(10_000); // the default, 11 s, gives the same error
    // It would still be busy, and give the next query the reply to this one.
    expect(pool.totalCount).toBe(0);
    expect(await pidOf(pool)).not.toBe(before);
    await pool.end();
  });
});

describe('inTransaction', () => {
  it('fails, and not the process, when the connection is lost between two queries', async () => {
    const pool = createPool(await db.freshUrl());
    const run = inTransaction(pool, async client => {
      const { rows } = await client.query('SELECT pg_backend_pid() AS pid');
      // Not `once` of node:events: it listens to errors too, and would hide the lack of a listener.
      const ended = new Promise<void>(resolve => client.once('end', resolve));
      await pool.query('SELECT pg_terminate_backend($1)', [rows[0].pid]);
      await ended;
      return client.query('SELECT 1');
    });
    await expect(run).rejects.toThrow('not queryable');
    expect(await pidOf(pool)).toEqual(expect.any(Number));
    await pool.end();
  });
});

describe('afterCommit', () => {
  const count = async (pool: Pool): Promise<unknown> =>
    (await pool.query('SELECT count(*)::int AS n FROM things')).rows[0].n;

  it('goes on after a callback that throws: the change is saved', async () => {
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const pool = await db.freshPool();
    await pool.query('CREATE TABLE things (id int)');
    const ran: string[] = [];
    const done = inTransaction(pool, async client => {
      afterCommit(client, () => ran.push('before'));
      afterCommit(client, () => {
        throw new Error('ada@example.com');
      });
      afterCommit(client, () => ran.push('after'));
      await client.query('INSERT INTO things VALUES (1)');
      return 'done';
    });
    expect(await done).toBe('done');
    expect(ran).toEqual(['before', 'after']);
    expect(await count(pool)).toBe(1);
    expect(pool.totalCount).toBe(1); // the connection is still good
    // Whatever the error says stays out of the log: it may hold anything.
    expect(error.mock.calls).toEqual([['A callback after a commit failed']]);
  });

  it('refuses one more from inside a callback, where it would never run', async () => {
    const pool = await db.freshPool();
    const nested = vi.fn();
    const refused: unknown[] = [];
    await inTransaction(pool, async client => {
      afterCommit(client, () => {
        try {
          afterCommit(client, nested);
        } catch (error) {
          refused.push(error);
        }
      });
    });
    expect(refused).toEqual([
      expect.objectContaining({ message: expect.stringContaining('inTransaction') }),
    ]);
    expect(nested).not.toHaveBeenCalled();
  });
});

describe('changeMany', () => {
  it('returns how many rows it changed', async () => {
    const pool = createPool(await db.freshUrl());
    await pool.query('CREATE TABLE things (id int PRIMARY KEY)');
    const insert = (upTo: number) =>
      inTransaction(pool, client =>
        changeMany(
          client,
          'INSERT INTO things SELECT generate_series(1, $1::int) ON CONFLICT DO NOTHING',
          [upTo],
        ),
      );
    expect(await insert(2)).toBe(2);
    expect(await insert(5)).toBe(3);
    expect(await insert(5)).toBe(0);
    await pool.end();
  });

  // Or as many logouts as the pool has connections would keep the server from everything else, for as
  // long as an administrator's change to the same rows takes.
  it('may take long, but waits for a lock no longer than any other query', async () => {
    const pool = createPool(await db.freshUrl());
    await pool.query('CREATE TABLE things (id int PRIMARY KEY)');
    const holder = await pool.connect();
    await holder.query('BEGIN');
    await holder.query('INSERT INTO things VALUES (1)');
    const started = Date.now();
    const change = inTransaction(pool, client =>
      changeMany(client, 'INSERT INTO things VALUES ($1) ON CONFLICT DO NOTHING', [1]),
    );
    await expect(change).rejects.toThrow('canceling statement due to lock timeout');
    expect(Date.now() - started).toBeLessThan(11_000);
    await holder.query('COMMIT');
    holder.release();
    expect((await pool.query('SHOW lock_timeout')).rows).toEqual([{ lock_timeout: '0' }]);
    await pool.end();
  }, 15_000);
});

describe('a server whose database stalls', () => {
  const NAME = `stalled-${randomUUID()}`;
  const LIMITS = { statement_timeout: '500', query_timeout: '1500' };

  it('answers 500 within the limit, keeps to its connections, and works again', async () => {
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const server = await startServer({}, { application_name: NAME, ...LIMITS });
    const watcher = createPool(await db.freshUrl());
    const origin = 'https://spa.example';
    const app = await addApp(server, { type: 'public', redirectUris: [`${origin}/cb`] });
    const http = request(server.address);
    const jwks = () => http.get('/.well-known/jwks.json');
    const ask = (): PromiseLike<request.Response>[] => [
      jwks().set('origin', origin),
      postToken(server, { client_id: app.clientId, grant_type: 'authorization_code' }),
      http.get(authorizeUrl(app, { redirect_uri: `${origin}/cb` })).set('accept', 'text/html'),
    ];
    const statuses = async (asked: PromiseLike<request.Response>[]): Promise<number[]> =>
      (await Promise.all(asked)).map(({ status }) => status);
    expect(await statuses(ask())).toEqual([200, 400, 303]);

    const holder = await server.pool.connect();
    await holder.query('BEGIN');
    await holder.query('LOCK TABLE apps');
    for (let round = 0; round < 4; round++) {
      const started = Date.now();
      const answers = await Promise.all([...ask(), ...ask(), ...ask()]);
      expect(Date.now() - started).toBeLessThan(3000);
      for (const { status, text } of answers) {
        expect(status).toBe(500);
        expect(text).not.toMatch(/statement|select|apps/i);
      }
    }
    await jwks().expect(200); // needs no table

    // Those of the last round may still be on their way out. One that nobody ended stays until the
    // lock goes.
    const backends = async (): Promise<number> =>
      (await watcher.query('SELECT FROM pg_stat_activity WHERE application_name = $1', [NAME]))
        .rowCount!;
    await vi.waitFor(async () =>
      expect(await backends()).toBeLessThanOrEqual(server.pool.options.max),
    );
    const logged = error.mock.calls.map(args => args.join(' '));
    expect(logged).toHaveLength(36);
    for (const line of logged) {
      expect(line).toContain('canceling statement due to statement timeout');
      expect(line).not.toMatch(/SELECT |FROM |cors_origins/);
      expect(line).not.toContain(origin);
      expect(line).not.toContain(app.clientId);
    }

    await holder.query('COMMIT');
    holder.release();
    expect(await statuses(ask())).toEqual([200, 400, 303]);
    await Promise.all([watcher.end(), server.close()]);
  });
});
