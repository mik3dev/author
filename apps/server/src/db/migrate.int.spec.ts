import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';
import type { Pool } from 'pg';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { usePgTestDb } from '../../test/test-db.js';
import { migrate, migrateFrom } from './migrate.js';
import { createPool } from './pool.js';

const db = usePgTestDb();

async function tableNames(pool: Pool): Promise<string[]> {
  const { rows } = await pool.query<{ table_name: string }>(
    'SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()',
  );
  return rows.map(row => row.table_name);
}

const versions = async (pool: Pool): Promise<unknown[]> =>
  (await pool.query('SELECT version FROM schema_migrations ORDER BY version')).rows;

describe('migrate', () => {
  let pool: Pool;
  let otherPool: Pool;
  const dirs: string[] = [];

  const migrationsDir = async (files: Record<string, string>): Promise<string> => {
    const dir = await mkdtemp(join(tmpdir(), 'author-migrations-'));
    dirs.push(dir);
    for (const [name, sql] of Object.entries(files)) await writeFile(join(dir, name), sql);
    return dir;
  };

  beforeEach(async () => {
    const url = await db.freshUrl();
    pool = createPool(url);
    otherPool = createPool(url);
  });
  afterEach(async () => {
    await Promise.all([pool.end(), otherPool.end()]);
    for (const dir of dirs.splice(0)) await rm(dir, { recursive: true });
  });

  it('creates every table and is idempotent', async () => {
    await migrate(pool);
    await migrate(pool);
    expect(await tableNames(pool)).toEqual(
      expect.arrayContaining([
        'apps',
        'audit_events',
        'authorization_codes',
        'authorization_requests',
        'refresh_tokens',
        'revoked_families',
        'revoked_jtis',
        'sealed_secrets',
        'signing_keys',
        'sso_sessions',
        'users',
      ]),
    );
  });

  it('runs once when two servers start together', async () => {
    await Promise.all([migrate(pool), migrate(otherPool)]);
    expect(await versions(pool)).toEqual([{ version: 1 }, { version: 2 }, { version: 3 }]);
  });

  it('leaves nothing behind when a migration fails', async () => {
    const dirWithBrokenSecondFile = await migrationsDir({
      '001_ok.sql': 'CREATE TABLE first (id int);',
      '002_broken.sql': 'CREATE TABLE half (id int); SELECT * FROM missing;',
    });
    await expect(migrateFrom(pool, dirWithBrokenSecondFile)).rejects.toThrow();
    expect(await versions(pool)).toEqual([{ version: 1 }]);
    expect(await tableNames(pool)).not.toContain('half');
    // The advisory lock was released: another server can still migrate.
    await migrateFrom(otherPool, await migrationsDir({ '001_ok.sql': 'SELECT 1;' }));
  });

  it('takes as long as it needs, whatever the limit of the other queries', async () => {
    const limited = createPool(
      await db.freshUrl({ statement_timeout: '200', query_timeout: '300' }),
    );
    const holder = await pool.connect();
    try {
      // Another server is migrating.
      await holder.query('SELECT pg_advisory_lock(7740101)');
      const done = migrateFrom(
        limited,
        await migrationsDir({ '001_big.sql': 'CREATE TABLE big (id int); SELECT pg_sleep(0.5);' }),
      );
      const settled = vi.fn();
      done.then(settled, settled);
      await setTimeout(500);
      expect(settled).not.toHaveBeenCalled();
      await holder.query('SELECT pg_advisory_unlock(7740101)');
      await done;
      expect(await versions(limited)).toEqual([{ version: 1 }]);
    } finally {
      holder.release(true);
      await limited.end();
    }
  });

  // Otherwise the next start runs it again, on tables that are already there.
  it('leaves nothing of a migration that cannot be noted as applied', async () => {
    const dir = await migrationsDir({
      '001_half.sql': 'CREATE TABLE half (id int); INSERT INTO schema_migrations VALUES (1);',
    });
    await expect(migrateFrom(pool, dir)).rejects.toThrow('duplicate key');
    expect(await tableNames(pool)).toEqual(['schema_migrations']);
    expect(await versions(pool)).toEqual([]);
  });

  it('applies files in numeric order, not in name order', async () => {
    await migrateFrom(
      pool,
      await migrationsDir({
        '10_later.sql': 'ALTER TABLE ordered ADD COLUMN added int;',
        '2_first.sql': 'CREATE TABLE ordered (id int);',
        'README.md': 'not a migration',
      }),
    );
    expect(await versions(pool)).toEqual([{ version: 2 }, { version: 10 }]);
  });

  it('refuses a .sql file without a numeric prefix instead of skipping it', async () => {
    const dir = await migrationsDir({ 'extra.sql': 'SELECT 1;' });
    await expect(migrateFrom(pool, dir)).rejects.toThrow('extra.sql');
  });

  it('refuses two files with the same number instead of skipping the second one', async () => {
    const dir = await migrationsDir({
      '1_one.sql': 'CREATE TABLE one (id int);',
      '001_other.sql': 'CREATE TABLE other (id int);',
    });
    await expect(migrateFrom(pool, dir)).rejects.toThrow('two migrations have the number 1');
    expect(await tableNames(pool)).toEqual([]);
  });
});
