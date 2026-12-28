import { randomBytes } from 'node:crypto';
import { setTimeout } from 'node:timers/promises';
import { createEnvelope, generateKek } from '@mik3dev/auth-envelope';
import type { Pool, PoolClient } from 'pg';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { untilBlockedBy } from '../../test/locks.js';
import { silenceNextReply } from '../../test/lost-commit.js';
import { usePgTestDb } from '../../test/test-db.js';
import { createPool } from '../db/pool.js';
import { DbKeyStore } from './db-key-store.js';
import { openOrCreateSecret, withKeyLock } from './sealed-secrets.js';

const db = usePgTestDb();

const WRONG_KEK = 'the KEK does not open the keys stored in the database';
const envelopeWith = (key: string) =>
  createEnvelope({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] });
const envelope = envelopeWith(generateKek('aes-kw').key);
const otherEnvelope = envelopeWith(generateKek('aes-kw').key);
const newSecret = () => randomBytes(32);

describe('openOrCreateSecret', () => {
  let pool: Pool;
  beforeEach(async () => {
    pool = await db.freshPool();
  });

  const rows = async () => (await pool.query('SELECT * FROM sealed_secrets ORDER BY name')).rows;

  it('creates the secret once, sealed for its name, and opens the same one afterwards', async () => {
    const created = await openOrCreateSecret(pool, envelope, 'pepper', newSecret);
    expect(created).toHaveLength(32);
    const create = vi.fn(newSecret);
    expect(await openOrCreateSecret(pool, envelope, 'pepper', create)).toEqual(created);
    expect(create).not.toHaveBeenCalled();

    const [row] = await rows();
    expect(await envelope.open(row.sealed, 'secret:pepper')).toEqual(created);
    for (const encoding of ['hex', 'base64', 'base64url'] as const) {
      expect(row.sealed).not.toContain(created.toString(encoding));
    }
  });

  it('gives every name its own secret', async () => {
    const one = await openOrCreateSecret(pool, envelope, 'one', newSecret);
    expect(await openOrCreateSecret(pool, envelope, 'two', newSecret)).not.toEqual(one);
  });

  it('creates one secret when two servers start together', async () => {
    const [a, b] = await Promise.all([
      openOrCreateSecret(pool, envelope, 'pepper', newSecret),
      openOrCreateSecret(pool, envelope, 'pepper', newSecret),
    ]);
    expect(a).toEqual(b);
    expect(await rows()).toHaveLength(1);
  });

  it('fails with a clear message and changes nothing when the KEK is wrong', async () => {
    await openOrCreateSecret(pool, envelope, 'pepper', newSecret);
    const before = await rows();
    await expect(openOrCreateSecret(pool, otherEnvelope, 'pepper', newSecret)).rejects.toThrow(
      WRONG_KEK,
    );
    expect(await rows()).toEqual(before);
  });

  it('seals nothing new with a KEK that does not open what is already there', async () => {
    await DbKeyStore.open(pool, envelope, { retireAfterMs: { access: 1, id: 1 } });
    await expect(openOrCreateSecret(pool, otherEnvelope, 'pepper', newSecret)).rejects.toThrow(
      WRONG_KEK,
    );
    expect(await rows()).toEqual([]);
  });

  it('does not take a database failure for a wrong KEK', async () => {
    const url = new URL(await db.freshUrl()); // not migrated: no tables
    const empty = createPool(url.href);
    await expect(openOrCreateSecret(empty, envelope, 'pepper', newSecret)).rejects.toMatchObject({
      code: '42P01',
    });
    await empty.end();
  });
});

describe('withKeyLock', () => {
  const settings = `SELECT current_setting('lock_timeout') AS lock,
    current_setting('idle_in_transaction_session_timeout') AS idle`;

  it('limits how long it waits and how long it may idle, in its transaction only', async () => {
    const pool = await db.freshPool();
    const { rows } = await withKeyLock(pool, client => client.query(settings));
    expect(rows).toEqual([{ lock: '30s', idle: '1min' }]);
    expect((await pool.query(settings)).rows).toEqual([{ lock: '0', idle: '0' }]);
  });

  it('gives up on a lock that somebody keeps', async () => {
    const pool = await db.freshPool();
    const held = Promise.withResolvers<void>();
    const done = Promise.withResolvers<void>();
    const holder = withKeyLock(pool, async () => {
      held.resolve();
      await done.promise;
    });
    await held.promise;
    const waiting = withKeyLock(pool, async () => 'got it', { lockMs: 100, idleMs: 60_000 });
    await expect(waiting).rejects.toMatchObject({ code: '55P03' }); // lock_not_available
    done.resolve();
    await holder;
  });

  it('has Postgres end each query after `queryMs`, only in this transaction', async () => {
    const pool = await db.freshPool();
    const limits = { queryMs: 200 };
    const slow = withKeyLock(pool, client => client.query('SELECT pg_sleep(1)'), limits);
    await expect(slow).rejects.toMatchObject({ code: '57014' }); // query_canceled
    const show = 'SHOW statement_timeout';
    const inside = await withKeyLock(pool, client => client.query(show), limits);
    expect(inside.rows).toEqual([{ statement_timeout: '200ms' }]);
    expect((await pool.query(show)).rows).toEqual([{ statement_timeout: '10s' }]);
  });

  it('frees the lock of a process that is stuck in its transaction', async () => {
    const pool = await db.freshPool();
    const held = Promise.withResolvers<void>();
    const stuck = withKeyLock(
      pool,
      async client => {
        held.resolve();
        await setTimeout(500);
        await client.query('SELECT 1');
      },
      { lockMs: 30_000, idleMs: 100 },
    );
    const failed = expect(stuck).rejects.toThrow();
    await held.promise;
    expect(await withKeyLock(pool, async () => 'got it')).toBe('got it');
    await failed;
  });

  it.each(['BEGIN', 'set_config', 'pg_advisory_xact_lock', 'SELECT 1'])(
    'gives up on %s when no reply comes',
    async query => {
      const pool = await db.freshPool();
      silenceNextReply(pool, query);
      const limits = { lockMs: 100, idleMs: 60_000, queryMs: 100 };
      const started = Date.now();
      const run = withKeyLock(pool, client => client.query('SELECT 1'), limits);
      await expect(run).rejects.toThrow('Query read timeout');
      // The limit of the pool, 11 s, would end it with the same error.
      expect(Date.now() - started).toBeLessThan(10_000);
    },
  );

  it('waits for the lock as long as its own limit says, not the one of the pool', async () => {
    const url = await db.freshUrl({ statement_timeout: '200', query_timeout: '300' });
    const pool = await db.freshPool(url);
    const held = Promise.withResolvers<void>();
    const holder = withKeyLock(pool, async () => {
      held.resolve();
      await setTimeout(500);
    });
    await held.promise;
    expect(await withKeyLock(pool, async () => 'got it')).toBe('got it');
    await holder;
  });

  it('reads what was committed while it waited, whatever the database defaults to', async () => {
    const url = await db.freshUrl();
    const pool = await db.freshPool(url);
    const strict = new URL(url);
    const options = strict.searchParams.get('options');
    strict.searchParams.set(
      'options',
      `${options} -c default_transaction_isolation=repeatable\\ read`,
    );
    const waiter = await db.freshPool(strict.href);
    expect((await waiter.query('SHOW default_transaction_isolation')).rows).toEqual([
      { default_transaction_isolation: 'repeatable read' },
    ]);

    const held = Promise.withResolvers<void>();
    const holder = withKeyLock(pool, async client => {
      held.resolve();
      await untilBlockedBy(pool, client as PoolClient);
      await client.query(`INSERT INTO sealed_secrets (name, sealed) VALUES ('late', 'x')`);
    });
    await held.promise;
    const read = withKeyLock(waiter, client => client.query('SELECT name FROM sealed_secrets'));
    await holder;
    expect((await read).rows).toEqual([{ name: 'late' }]);
  });
});
