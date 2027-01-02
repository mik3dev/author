import { randomUUID } from 'node:crypto';
import { copyFile, mkdir } from 'node:fs/promises';
import { join } from 'node:path';
import type { Pool } from 'pg';
import { beforeAll, describe, expect, it, onTestFinished } from 'vitest';
import { addEvent, eventsIn } from '../../test/audit.js';
import { usePgTestDb } from '../../test/test-db.js';
import { migrate, migrateFrom } from '../db/migrate.js';
import { createPool, inTransaction } from '../db/pool.js';

const SERVER = join(import.meta.dirname, '../..');
const NOT_ALLOWED = { code: '42501' };
const CHECK_VIOLATION = { code: '23514' };
const DAY_MS = 24 * 3_600_000;

const db = usePgTestDb();

describe('audit_events', () => {
  let pool: Pool;
  beforeAll(async () => {
    pool = await db.freshPool();
  });

  const daysAgo = (days: number): Date => new Date(Date.now() - days * DAY_MS);
  const whenPruning = (text: string, id: string): Promise<void> =>
    inTransaction(pool, async client => {
      await client.query(`SELECT set_config('author.audit_prune', 'on', true)`);
      await client.query(text, [id]);
    });

  it('refuses an update', async () => {
    const event = await addEvent(pool);
    const update = pool.query(`UPDATE audit_events SET action = 'x'`);
    await expect(update).rejects.toMatchObject(NOT_ALLOWED);
    expect(await eventsIn(pool)).toContainEqual(event);
  });

  it('refuses an update of an old event, also when pruning', async () => {
    const event = await addEvent(pool, { at: daysAgo(91) });
    const update = whenPruning(`UPDATE audit_events SET action = 'x' WHERE id = $1`, event.id);
    await expect(update).rejects.toMatchObject(NOT_ALLOWED);
    expect(await eventsIn(pool)).toContainEqual(event);
  });

  it('refuses to be truncated', async () => {
    const event = await addEvent(pool);
    await expect(pool.query('TRUNCATE audit_events')).rejects.toMatchObject(NOT_ALLOWED);
    expect(await eventsIn(pool)).toContainEqual(event);
  });

  it.each([
    ['a new event', 1, false, false],
    ['an old event', 91, false, false],
    ['a new event, when pruning', 89, true, false],
    ['an old event, when pruning', 91, true, true],
  ])('deletes %s: %i days, %s, %s', async (_name, days, pruning, allowed) => {
    const event = await addEvent(pool, { at: daysAgo(days) });
    const text = 'DELETE FROM audit_events WHERE id = $1';
    const deletion = pruning ? whenPruning(text, event.id) : pool.query(text, [event.id]);
    if (allowed) {
      await deletion;
      expect(await eventsIn(pool)).not.toContainEqual(event);
    } else {
      await expect(deletion).rejects.toMatchObject(NOT_ALLOWED);
      expect(await eventsIn(pool)).toContainEqual(event);
    }
  });

  it('refuses a failure without a reason, and a reason without a failure', async () => {
    const failed = { action: 'login.failed', outcome: 'failed', reason: 'disabled' } as const;
    for (const wrong of [
      { ...failed, reason: null },
      { ...failed, outcome: 'ok' as const },
    ]) {
      await expect(addEvent(pool, wrong)).rejects.toMatchObject(CHECK_VIOLATION);
    }
    await addEvent(pool, failed);
  });
});

describe('migrations 003 and 004', () => {
  it('leave what a database has as it is, and nobody is an auditor', async () => {
    // A place of its own that stays, in what Git ignores: each run copies the same two files to it.
    const before003 = join(SERVER, 'node_modules/.cache/migrations-before-003');
    await mkdir(before003, { recursive: true });
    for (const name of ['001_init.sql', '002_sessions_of_alpha_6.sql']) {
      await copyFile(join(SERVER, 'migrations', name), join(before003, name));
    }
    const pool = createPool(await db.freshUrl());
    onTestFinished(() => pool.end());
    await migrateFrom(pool, before003);

    const userId = randomUUID();
    await pool.query(
      `INSERT INTO users (id, email, name, password_hash) VALUES ($1, 'a@example.test', 'A', 'h')`,
      [userId],
    );
    await pool.query(
      `INSERT INTO apps (client_id, name, type, redirect_uris)
       VALUES ('app', 'App', 'public', '{https://app.test/cb}')`,
    );
    await pool.query(
      `INSERT INTO sso_sessions (sid, browser_id, cookie_hash, user_id, auth_time_ms, amr, expires_at)
       VALUES ($1, $1, 'c', $2, 1, '{pwd}', 2)`,
      [randomUUID(), userId],
    );
    const data = async () => [
      ...(await pool.query('SELECT * FROM users')).rows,
      ...(await pool.query('SELECT * FROM apps')).rows,
      ...(await pool.query('SELECT * FROM sso_sessions')).rows,
    ];
    const [user, ...others] = await data();
    expect(others).toHaveLength(2);

    await migrate(pool);
    expect(await data()).toEqual([{ ...user, is_auditor: false }, ...others]);
    expect(await eventsIn(pool)).toEqual([]);
  });
});
