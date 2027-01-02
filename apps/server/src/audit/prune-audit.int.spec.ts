import type { Pool } from 'pg';
import { beforeEach, describe, expect, it } from 'vitest';
import { addEvent, type EventRow, eventsIn } from '../../test/audit.js';
import { captureEverything } from '../../test/logs.js';
import { usePgTestDb } from '../../test/test-db.js';
import { pruneAudit } from './prune-audit.js';

const NOT_ALLOWED = { code: '42501' };
const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;

const db = usePgTestDb();
let pool: Pool;
beforeEach(async () => {
  pool = await db.freshPool();
});

const addAged = (ageMs: number): Promise<EventRow> =>
  addEvent(pool, { at: new Date(Date.now() - ageMs) });
const addOld = async (...days: number[]): Promise<EventRow[]> => {
  const events: EventRow[] = [];
  for (const age of days) events.push(await addAged(age * DAY));
  return events;
};

describe('pruneAudit', () => {
  it.each([
    [90, [89], 2],
    [550, [89, 91], 1],
    [36_500, [89, 91, 600], 0],
  ])('with %i days, leaves the events of %j days', async (retention, left, deleted) => {
    const ages = [89, 91, 600];
    const events = await addOld(...ages);
    expect(await pruneAudit(pool, retention)).toBe(deleted);
    expect(await eventsIn(pool)).toEqual(events.filter((_, i) => left.includes(ages[i]!)));
  });

  // At 90 days the limits of the query and of the trigger are the same: one clock for both.
  it.each([90, 550])('keeps one until it is %i days old, to the minute', async retention => {
    const young = await addAged(retention * DAY - MINUTE);
    await addAged(retention * DAY + MINUTE);
    expect(await pruneAudit(pool, retention)).toBe(1);
    expect(await eventsIn(pool)).toEqual([young]);
  });

  it.each([89, 1, 0, -1])('deletes nothing at all with %i days', async retention => {
    const events = await addOld(1, 89, 91, 600);
    await expect(pruneAudit(pool, retention)).rejects.toMatchObject(NOT_ALLOWED);
    expect(await eventsIn(pool)).toEqual(events);
  });

  it('leaves the connection as it was: a DELETE on it is refused', async () => {
    const [, old] = await addOld(600, 91);
    const pid = async () => (await pool.query('SELECT pg_backend_pid() AS pid')).rows;
    const before = await pid();
    expect(await pruneAudit(pool, 550)).toBe(1);
    expect(await pid()).toEqual(before);
    expect(pool.totalCount).toBe(1);
    await expect(pool.query('DELETE FROM audit_events')).rejects.toMatchObject(NOT_ALLOWED);
    expect(await eventsIn(pool)).toEqual([old]);
  });

  it('leaves no connection that may delete after it failed', async () => {
    const events = await addOld(600);
    await pool.query(
      `CREATE FUNCTION fail() RETURNS trigger LANGUAGE plpgsql
         AS $$ BEGIN RAISE EXCEPTION 'no' USING ERRCODE = 'disk_full'; END $$`,
    );
    await pool.query(
      `CREATE TRIGGER z_fail BEFORE DELETE ON audit_events
         FOR EACH ROW EXECUTE FUNCTION fail()`,
    );
    await expect(pruneAudit(pool, 550)).rejects.toMatchObject({ code: '53100' });
    await pool.query('DROP TRIGGER z_fail ON audit_events');
    await expect(pool.query('DELETE FROM audit_events')).rejects.toMatchObject(NOT_ALLOWED);
    expect(await eventsIn(pool)).toEqual(events);
  });

  // A login and a change to an app write theirs in a transaction of their own.
  it('neither waits for an event that is being written nor keeps one waiting', async () => {
    await addOld(600, 600);
    const writer = await pool.connect();
    const pruner = await pool.connect();
    const insert = `INSERT INTO audit_events (action, outcome) VALUES ('logout', 'ok')`;
    try {
      await writer.query('BEGIN');
      await writer.query(insert);
      expect(await pruneAudit(pool, 550)).toBe(2);
      await writer.query('COMMIT');

      await addOld(600);
      await pruner.query(`BEGIN; SELECT set_config('author.audit_prune', 'on', true)`);
      await pruner.query(`DELETE FROM audit_events WHERE at < now() - interval '550 days'`);
      await writer.query(`SET lock_timeout = '1s'`);
      await writer.query(insert);
      await pruner.query('COMMIT');
    } finally {
      writer.release(true);
      pruner.release(true);
    }
    expect(await eventsIn(pool)).toHaveLength(2);
  });

  // Two deletions at once can take the same rows in another order, and wait for each other.
  it('leaves it to another server that is at it', async () => {
    const events = await addOld(600, 600);
    const other = await pool.connect();
    const { lines, stop } = captureEverything();
    try {
      await other.query('BEGIN');
      await other.query(`SELECT pg_advisory_xact_lock('audit_events'::regclass::oid::bigint)`);
      expect(await pruneAudit(pool, 550)).toBe(0);
      expect(await eventsIn(pool)).toEqual(events);
      await other.query('COMMIT');
      expect(await pruneAudit(pool, 550)).toBe(2);
    } finally {
      stop();
      other.release(true);
    }
    expect(lines).toEqual([
      'Another server is pruning audit_events, and this one leaves it to that',
    ]);
  });

  it('works for two servers at once', async () => {
    await pool.query(
      `INSERT INTO audit_events (action, outcome, at)
       SELECT 'logout', 'ok', now() - make_interval(days => 551, secs => i)
         FROM generate_series(1, 3000) i`,
    );
    const counts = await Promise.all([1, 2, 3].map(() => pruneAudit(pool, 550)));
    expect(counts.reduce((sum, count) => sum + count)).toBe(3000);
    expect(await eventsIn(pool)).toEqual([]);
  });
});
