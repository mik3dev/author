import { Logger } from '@nestjs/common';
import type { Pool } from 'pg';
import { changeMany, inTransaction } from '../db/pool.js';

const logger = new Logger('Prune');

/**
 * Deletes the events older than `retentionDays`, and returns how many. By the clock of Postgres, as
 * the trigger of the table: with another one, at 90 days it could ask for an event that is refused.
 *
 * All that is due goes in one commit. The export relies on it: it takes the earliest event of its
 * search, or of the 1,000 lowest ids of it, for a sign that none was deleted meanwhile
 * (`AuditReader.oldest`). So this must not skip a locked row, and if it ever has to delete in parts,
 * then the earliest by `at` first.
 *
 * When the connection is lost at the COMMIT, nobody knows whether the events went: it throws, and the
 * log says that it failed, but they may be gone.
 */
export const pruneAudit = (pool: Pool, retentionDays: number): Promise<number> =>
  inTransaction(pool, async client => {
    // Two deletions at once can take the same rows in another order, and each wait for the other.
    const { rows } = await client.query<{ mine: boolean }>(
      `SELECT pg_try_advisory_xact_lock('audit_events'::regclass::oid::bigint) AS mine`,
    );
    if (rows[0]?.mine !== true) {
      logger.log('Another server is pruning audit_events, and this one leaves it to that');
      return 0;
    }
    // For this transaction only: on the connection, the next DELETE of anybody would pass too.
    await client.query(`SELECT set_config('author.audit_prune', 'on', true)`);
    // One statement is enough: measured, 1 million events take 2 to 3 seconds, and 32 on a disk of 10
    // MB/s. When the 5 minutes of `changeMany` are over, nothing is deleted and every run fails. By
    // those rates, and not measured, that is at about 100 million events, or 9 on such a disk. Who is
    // past it already has to raise the retention first, until a run succeeds, and then lower it in
    // steps.
    return changeMany(
      client,
      'DELETE FROM audit_events WHERE at < now() - make_interval(days => $1)',
      [retentionDays],
    );
  });
