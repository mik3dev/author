import type { PoolClient } from 'pg';
import { afterCommit, type Querier } from '../db/pool.js';
import { type Fields, logEvent } from '../events.js';
import { type AuditEvent, lineOf, type StoredEvent } from './audit-event.js';
import { requestAddress } from './request-address.js';

/** Writes the event, with the address of the request under way. Logs nothing: see `logStored`. */
export async function insertEvent(db: Querier, event: AuditEvent): Promise<StoredEvent> {
  const ip = requestAddress();
  const { rows } = await db.query<{ id: string; at: Date }>(
    `INSERT INTO audit_events
       (action, outcome, reason, actor_id, user_id, client_id, app_name, sid, ip, details)
     VALUES ($1, $2, $3, $4, $5, $6,
       coalesce($7, (SELECT name FROM apps WHERE client_id = $6)), $8, $9, $10)
     RETURNING id, at`,
    [
      event.action,
      event.reason === undefined ? 'ok' : 'failed',
      event.reason,
      event.actorId,
      event.userId,
      event.clientId,
      event.appName,
      event.sid,
      ip,
      event.details,
    ],
  );
  const { id, at } = rows[0]!;
  return { ...event, id, at, ip };
}

/** The log line of an event that the table has for good: after the commit. */
export function logStored(event: StoredEvent, extra: Fields = {}): void {
  const { name, fields } = lineOf(event);
  const { at, ip, id } = event;
  logEvent(name, { ...fields, ...extra, at: at.toISOString(), ip, auditId: id });
}

/** In the transaction of `client`; its line is logged after the commit. */
export async function recordEvent(client: PoolClient, event: AuditEvent): Promise<void> {
  const stored: StoredEvent[] = [];
  // Ahead of the insert: outside of a transaction it throws, and the row would stay without a line.
  afterCommit(client, () => stored.forEach(one => logStored(one)));
  stored.push(await insertEvent(client, event));
}
