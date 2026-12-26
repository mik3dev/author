import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Pool, PoolClient } from 'pg';
import { limited, NO_LIMIT_MS } from './pool.js';

// Two levels up from both `src/db/` and `dist/db/`.
const MIGRATIONS = fileURLToPath(new URL('../../migrations/', import.meta.url));
// Serializes servers that start together.
const LOCK_KEY = 7_740_101;

type Migration = { version: number; path: string };

/** The `.sql` files of `dir`, ordered by their numeric prefix. */
async function listMigrations(dir: string): Promise<Migration[]> {
  const names = (await readdir(dir)).filter(name => name.endsWith('.sql'));
  const migrations = names
    .map(name => {
      const prefix = /^[0-9]+/.exec(name)?.[0];
      // Skipping it silently would leave the database behind the code.
      if (prefix === undefined) throw new Error(`migration without a numeric prefix: ${name}`);
      return { version: Number(prefix), path: join(dir, name) };
    })
    .sort((a, b) => a.version - b.version);
  // On a database that already has that number, the second file would be skipped silently.
  const repeated = migrations.find((m, i) => m.version === migrations[i - 1]?.version);
  if (repeated) throw new Error(`two migrations have the number ${repeated.version}`);
  return migrations;
}

async function apply(client: PoolClient, { version, path }: Migration): Promise<void> {
  const sql = await readFile(path, 'utf8');
  await client.query('BEGIN');
  // On a big table it may take long, and a limit would only start it over.
  await client.query(limited(sql, NO_LIMIT_MS));
  await client.query('INSERT INTO schema_migrations (version) VALUES ($1)', [version]);
  await client.query('COMMIT');
}

/** Applies the pending migrations of `dir`, each one in its own transaction. */
export async function migrateFrom(pool: Pool, dir: string): Promise<void> {
  const migrations = await listMigrations(dir);
  const client = await pool.connect();
  try {
    // For this connection, which is closed at the end.
    await client.query('SET statement_timeout = 0');
    // As long as the migrations of another server take.
    await client.query(limited('SELECT pg_advisory_lock($1)', NO_LIMIT_MS, [LOCK_KEY]));
    await client.query('CREATE TABLE IF NOT EXISTS schema_migrations (version int PRIMARY KEY)');
    const { rows } = await client.query<{ version: number }>(
      'SELECT version FROM schema_migrations',
    );
    const applied = new Set(rows.map(row => row.version));
    for (const migration of migrations) {
      if (!applied.has(migration.version)) await apply(client, migration);
    }
  } finally {
    // Closing the connection (not returning it to the pool) releases the lock and rolls back a
    // failed transaction, whatever state the client was left in.
    client.release(true);
  }
}

export function migrate(pool: Pool): Promise<void> {
  return migrateFrom(pool, MIGRATIONS);
}
