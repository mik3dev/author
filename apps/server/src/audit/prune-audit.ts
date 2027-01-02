import type { Pool } from 'pg';
import { changeMany, inTransaction } from '../db/pool.js';

/**
 * Deletes the events older than `retentionDays`, and returns how many. By the clock of Postgres, as
 * the trigger of the table: with another one, at 90 days it could ask for an event that is refused.
 *
 * All that is due goes in one commit. The export relies on it: it takes the earliest event of its
 * search for a sign that none was deleted meanwhile (`AuditExport`). So this must not skip a locked
 * row, and if it ever has to delete in parts, then the earliest by `at` first.
 */
export const pruneAudit = (pool: Pool, retentionDays: number): Promise<number> =>
  inTransaction(pool, async client => {
    // For this transaction only: on the connection, the next DELETE of anybody would pass too.
    await client.query(`SELECT set_config('author.audit_prune', 'on', true)`);
    // One statement is enough: measured, 1 million events take 2 to 3 seconds, and 32 on a disk of 10
    // MB/s. When the 5 minutes of `changeMany` are over, nothing is deleted and every run fails. That
    // is at about 100 million events, or 9 on such a disk: then lower the retention in steps.
    return changeMany(
      client,
      'DELETE FROM audit_events WHERE at < now() - make_interval(days => $1)',
      [retentionDays],
    );
  });
