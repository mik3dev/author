import { Logger } from '@nestjs/common';
import type { Pool, QueryConfig } from 'pg';
import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { addApp, authorizeUrl } from '../../test/apps.js';
import { startServer } from '../../test/harness.js';
import { silenceNextReply } from '../../test/lost-commit.js';
import { usePgTestDb } from '../../test/test-db.js';
import { postToken } from '../../test/token-client.js';
import { createPool, inTransaction } from './pool.js';

const db = usePgTestDb();
afterEach(() => vi.restoreAllMocks());

const SLOW = 'SELECT pg_sleep(1)';
const pidOf = async (pool: Pool): Promise<unknown> =>
  (await pool.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;

describe('the limit of a query', () => {
  it('is 10 seconds', async () => {
    const pool = createPool(await db.freshUrl());
    expect(pool.options.query_timeout).toBe(10_000);
    await pool.end();
  });

  // 0 is no way to have no limit: `pg` takes it for "not set".
  const zero: QueryConfig & { query_timeout: number } = { text: SLOW, query_timeout: 0 };
  it.each<[string, (pool: Pool) => Promise<unknown>]>([
    ['a query of the pool', pool => pool.query(SLOW)],
    ['a query that asks for a limit of 0', pool => pool.query(zero)],
    ['a query in a transaction', pool => inTransaction(pool, client => client.query(SLOW))],
    [
      'a COMMIT without a reply',
      pool => {
        silenceNextReply(pool, 'COMMIT');
        return inTransaction(pool, client => client.query('SELECT 1'));
      },
    ],
  ])('ends %s, and its connection', async (_, run) => {
    const pool = createPool(await db.freshUrl({ query_timeout: '200' }));
    const before = await pidOf(pool);
    await expect(run(pool)).rejects.toThrow('Query read timeout');
    // It would still be busy, and give the next query the reply to this one.
    expect(pool.totalCount).toBe(0);
    expect(await pidOf(pool)).not.toBe(before);
    await pool.end();
  });
});

describe('a server whose database stalls', () => {
  it('answers 500 within the limit, and works again afterwards', async () => {
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const server = await startServer({}, { query_timeout: '1000' });
    const origin = 'https://spa.example';
    const app = await addApp(server, { type: 'public', redirectUris: [`${origin}/cb`] });
    const http = request(server.address);
    const jwks = () => http.get('/.well-known/jwks.json');
    const ask = async (): Promise<number[]> => {
      const answers = await Promise.all([
        jwks().set('origin', origin),
        postToken(server, { client_id: app.clientId, grant_type: 'authorization_code' }),
        http.get(authorizeUrl(app, { redirect_uri: `${origin}/cb` })).set('accept', 'text/html'),
      ]);
      return answers.map(({ status }) => status);
    };
    expect(await ask()).toEqual([200, 400, 303]);

    const holder = await server.pool.connect();
    await holder.query('BEGIN');
    await holder.query('LOCK TABLE apps');
    const started = Date.now();
    expect(await ask()).toEqual([500, 500, 500]);
    expect(Date.now() - started).toBeLessThan(3000);
    expect(error).toHaveBeenCalledTimes(3);
    await jwks().expect(200); // needs no table
    await holder.query('COMMIT');
    holder.release();

    expect(await ask()).toEqual([200, 400, 303]);
    await server.close();
  });
});
