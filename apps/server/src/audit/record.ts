import type { PoolClient } from 'pg';
import { afterCommit, type Querier } from '../db/pool.js';
import { type Fields, logEvent } from '../events.js';
import { type AuditEvent, lineOf, type StoredEvent } from './audit-event.js';
import { requestAddress } from './request-address.js';

/** Writes the event, with the address of the request under way. Logs nothing: see `logStored`. */
export const insertEvent = (db: Querier, event: AuditEvent): Promise<StoredEvent> =>
  insertEventFrom(db, event, requestAddress());

/** The same for a request that may be over, whose address was read before. */
export async function insertEventFrom(
  db: Querier,
  event: AuditEvent,
  ip: string | undefined,
): Promise<StoredEvent> {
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

/** The log line of an event that the table does not have: with `at`, when it happened, and no id. */
export function logUnstored({
  event,
  at,
  ip,
  extra,
}: {
  event: AuditEvent;
  at: Date;
  ip: string | undefined;
  extra: Fields;
}): void {
  const { name, fields } = lineOf(event);
  logEvent(name, { ...fields, ...extra, at: at.toISOString(), ip });
}

/** In the transaction of `client`; its line is logged after the commit. */
export async function recordEvent(client: PoolClient, event: AuditEvent): Promise<void> {
  const stored: StoredEvent[] = [];
  // Ahead of the insert: outside of a transaction it throws, and the row would stay without a line.
  afterCommit(client, () => stored.forEach(one => logStored(one)));
  stored.push(await insertEvent(client, event));
}

/**
 * `app.sign-in`, in the transaction that makes the code. Nothing when there is one of the same user,
 * app and sid in the last minute: a repeat within it is the same sign-in.
 *
 * Two at once would both see none, so the second waits here until the first has committed, and only
 * then looks, in a statement of its own. That lock cannot be part of a deadlock: only this function
 * takes it, as the last one of its transaction (`AuthorizationFlow.complete`), and who has it waits
 * for nobody any more. The event has no foreign keys, and the name of the app is read without a lock.
 */
export async function recordAppSignIn(
  client: PoolClient,
  { userId, clientId, sid }: { userId: string; clientId: string; sid: string },
): Promise<void> {
  await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [
    `${userId} ${clientId} ${sid}`,
  ]);
  // The clock of `at`. `now()` is when the transaction began, which may be before the wait.
  const { rows } = await client.query<{ found: boolean }>(
    `SELECT EXISTS (SELECT FROM audit_events
       WHERE action = 'app.sign-in' AND user_id = $1 AND client_id = $2 AND sid = $3
         AND at > clock_timestamp() - interval '1 minute') AS found`,
    [userId, clientId, sid],
  );
  if (rows[0]?.found === true) return;
  await recordEvent(client, { action: 'app.sign-in', actorId: userId, userId, clientId, sid });
}
