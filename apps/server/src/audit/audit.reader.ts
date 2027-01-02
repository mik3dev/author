import { Inject, Injectable } from '@nestjs/common';
import type { Pool } from 'pg';
import { PG_POOL } from '../db/pool.js';
import type { StoredEvent } from './audit-event.js';
import type { AuditFilter } from './audit-filter.js';

/** An event with the names of its users as they are now. Without one, that user is not there. */
export interface AuditRow extends StoredEvent {
  outcome: 'ok' | 'failed';
  actorName?: string;
  actorEmail?: string;
  userName?: string;
  userEmail?: string;
}

/** `ownOf`: only the events that are about this user, and not what they did to others. */
export type Search = AuditFilter | { ownOf: string };

const COLUMNS = `e.id, e.at, e.action, e.outcome, e.reason, e.actor_id AS "actorId",
  e.user_id AS "userId", e.client_id AS "clientId", e.app_name AS "appName", e.sid, e.ip, e.details,
  actor.name AS "actorName", actor.email AS "actorEmail",
  subject.name AS "userName", subject.email AS "userEmail"`;

type Param = (value: unknown) => string;

/** Whom the events are about. Two sets for `user`, so that each can use its own index. */
function peopleOf(search: Search, param: Param): string[] {
  if ('ownOf' in search) return [`user_id = ${param(search.ownOf)}`];
  if (search.user === undefined) return ['true'];
  const user = param(search.user);
  return [`actor_id = ${user}`, `user_id = ${user}`];
}

/** What all the events have in common. */
function conditionsOf(search: Search, before: string | undefined, param: Param): string[] {
  const { app, action, from, until }: AuditFilter = 'ownOf' in search ? {} : search;
  const conditions: [string, unknown][] = [
    ['client_id =', app],
    ['action =', action],
    ['at >=', from],
    ['at <', until],
    ['id <', before],
  ];
  return conditions
    .filter(([, value]) => value !== undefined)
    .map(([condition, value]) => `${condition} ${param(value)}`);
}

// More than the events that are written while the clock of Postgres goes back a little.
const FIRST_IDS = 1000;

/** The events at one end of a search. Every value is a parameter, and the limit is the last one. */
function idsOf(
  search: Search,
  order: 'id DESC' | 'id ASC' | 'at ASC',
  limit: number,
  before?: string,
) {
  const values: unknown[] = [];
  const param: Param = value => `$${values.push(value)}`;
  const conditions = conditionsOf(search, before, param);
  const people = peopleOf(search, param);
  const most = param(limit);
  const found = people.map(
    who => `(SELECT id, at FROM audit_events WHERE ${[who, ...conditions].join(' AND ')}
      ORDER BY ${order} LIMIT ${most})`,
  );
  return { text: found.join(' UNION '), values };
}

/** The newest `limit` events of a search. */
function queryOf(search: Search, limit: number, before?: string) {
  const ids = idsOf(search, 'id DESC', limit, before);
  const text = `SELECT ${COLUMNS}
    FROM (${ids.text}) AS found
      JOIN audit_events e USING (id)
      LEFT JOIN users actor ON actor.id = e.actor_id
      LEFT JOIN users subject ON subject.id = e.user_id
    ORDER BY e.id DESC LIMIT $${ids.values.length}`;
  return { text, values: ids.values };
}

/**
 * Whether the oldest event is looked for by its time. By id, Postgres would read all that is before
 * "From" first, also for an app or an action: their indexes know nothing of days. A user has few
 * enough events to go through them.
 */
function goesByTime(search: Search): boolean {
  if ('ownOf' in search || search.user !== undefined) return false;
  return search.from !== undefined || (search.app === undefined && search.action === undefined);
}

const withoutNulls = (row: object): object =>
  Object.fromEntries(Object.entries(row).filter(([, value]) => value !== null));

/** Reads the events, for the page and for the export. */
@Injectable()
export class AuditReader {
  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  /** Newest first, those with an id below `before`. With `older`, there are more below that one. */
  async page(
    search: Search,
    limit: number,
    before?: string,
  ): Promise<{ rows: AuditRow[]; older?: string }> {
    const found = await this.pool.query<object>(queryOf(search, limit + 1, before));
    const rows = found.rows.slice(0, limit).map(row => withoutNulls(row) as AuditRow);
    return found.rows.length > limit ? { rows, older: rows.at(-1)?.id } : { rows };
  }

  /** The id of the newest event of a search. */
  async newest(search: Search): Promise<string | undefined> {
    return (await this.page(search, 1)).rows[0]?.id;
  }

  /**
   * The id of the earliest event of a search, which the pruning deletes before the others. Where the
   * lowest ids are faster to find, the earliest of the first 1,000: the order is the same, but for a
   * clock that was set back, or two events written at once. After such a clock, the pruning may take
   * this one and none that the file misses, and a whole export is refused: trying again works.
   */
  async oldest(search: Search): Promise<string | undefined> {
    const { text, values } = goesByTime(search)
      ? idsOf(search, 'at ASC', 1)
      : idsOf(search, 'id ASC', FIRST_IDS);
    const found = await this.pool.query<{ id: string }>(
      `SELECT id FROM (${text}) AS found ORDER BY at, id LIMIT 1`,
      values,
    );
    return found.rows[0]?.id;
  }

  /** Whether the event is still there. */
  async has(id: string): Promise<boolean> {
    return (await this.pool.query('SELECT FROM audit_events WHERE id = $1', [id])).rowCount === 1;
  }
}
