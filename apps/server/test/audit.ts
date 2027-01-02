import type { Pool } from 'pg';
import type { Action } from '../src/audit/audit-event.js';

/** A row of `audit_events`, with the names of its columns. */
export interface EventRow {
  id: string;
  at: Date;
  action: string;
  outcome: 'ok' | 'failed';
  reason: string | null;
  actor_id: string | null;
  user_id: string | null;
  client_id: string | null;
  app_name: string | null;
  sid: string | null;
  ip: string | null;
  details: Record<string, unknown> | null;
}

/** Every event, the oldest first. */
export const eventsIn = async (pool: Pool): Promise<EventRow[]> =>
  (await pool.query<EventRow>('SELECT * FROM audit_events ORDER BY id')).rows;

/** Writes a row past the server, so that it can have any `at`. */
export async function addEvent(
  pool: Pool,
  fields: Partial<Omit<EventRow, 'id'>> = {},
): Promise<EventRow> {
  const row = { action: 'login.succeeded', outcome: 'ok', ...fields };
  const names = Object.keys(row);
  const { rows } = await pool.query<EventRow>(
    `INSERT INTO audit_events (${names.join(', ')})
     VALUES (${names.map((_, i) => `$${i + 1}`).join(', ')}) RETURNING *`,
    Object.values(row),
  );
  return rows[0]!;
}

/** From now on the table takes no event of this action. Returns what ends that. */
export async function refuseEvents(pool: Pool, action: Action): Promise<() => Promise<void>> {
  const name = `"refuse ${action}"`;
  await pool.query(
    `ALTER TABLE audit_events ADD CONSTRAINT ${name} CHECK (action <> '${action}') NOT VALID`,
  );
  return async () => {
    await pool.query(`ALTER TABLE audit_events DROP CONSTRAINT ${name}`);
  };
}
