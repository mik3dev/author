import { randomBytes } from 'node:crypto';
import type { Pool } from 'pg';
import { afterAll } from 'vitest';
import { migrate } from '../src/db/migrate.js';
import { createPool } from '../src/db/pool.js';

// Adapted from the library example's `src/storage/pg/pg-test-db.ts`.

const UNSET =
  "TEST_DATABASE_URL is not set: run 'pnpm db:test', then set TEST_DATABASE_URL=postgres://postgres@127.0.0.1:55433/postgres";

/**
 * Fresh schema per call (selected through `search_path`), dropped after the test file.
 * Throws without TEST_DATABASE_URL: these tests are never skipped.
 */
export function usePgTestDb(): {
  freshUrl(params?: Record<string, string>): Promise<string>;
  freshPool(url?: string): Promise<Pool>;
} {
  const url = process.env.TEST_DATABASE_URL;
  if (!url) throw new Error(UNSET);
  const schemas: string[] = [];
  const pools: Pool[] = [];

  const admin = async (statements: string[]): Promise<void> => {
    const pool = createPool(url);
    try {
      for (const statement of statements) await pool.query(statement);
    } finally {
      await pool.end();
    }
  };

  afterAll(async () => {
    await Promise.all(pools.filter(pool => !pool.ended).map(pool => pool.end()));
    await admin(schemas.map(schema => `DROP SCHEMA IF EXISTS "${schema}" CASCADE`));
  });

  /**
   * A URL whose connections use a fresh, empty schema; the app under test migrates it. What `pg`
   * reads in `params` wins over the options of the pool: `query_timeout`, to not wait for 10 s.
   */
  const freshUrl = async (params: Record<string, string> = {}): Promise<string> => {
    const schema = `t_${randomBytes(6).toString('hex')}`;
    await admin([`CREATE SCHEMA "${schema}"`]);
    schemas.push(schema);
    const copy = new URL(url);
    copy.searchParams.set('options', `-c search_path=${schema}`);
    for (const [name, value] of Object.entries(params)) copy.searchParams.set(name, value);
    return copy.toString();
  };

  return {
    freshUrl,
    /** A migrated pool on a fresh schema (or on the one of `url`), ended after the test file. */
    freshPool: async url => {
      const pool = createPool(url ?? (await freshUrl()));
      pools.push(pool);
      await migrate(pool);
      return pool;
    },
  };
}
