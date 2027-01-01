import { pipeline } from 'node:stream/promises';
import { Inject, Injectable } from '@nestjs/common';
import type { Response } from 'express';
import type { Pool } from 'pg';
import { inTransaction, PG_POOL } from '../db/pool.js';
import { PageException } from '../http/error-pages.filter.js';
import { pageLimit } from '../http/page-limit.js';
import type { Viewer } from '../sso/admin.guard.js';
import { AuditReader, type AuditRow, type Search } from './audit.reader.js';
import { csvLine } from './csv.js';
import { recordEvent } from './record.js';

/** For all the exports together. */
export const EXPORT_LIMIT = pageLimit('audit-export', 10);

const ROWS = 1000;
// The names of users as they are now. No emails: the ids tell two people of one name apart.
const COLUMNS: Record<string, (row: AuditRow) => string | undefined> = {
  id: row => row.id,
  at: row => row.at.toISOString(),
  action: row => row.action,
  outcome: row => row.outcome,
  reason: row => row.reason,
  actor_id: row => row.actorId,
  actor_name: row => row.actorName,
  user_id: row => row.userId,
  user_name: row => row.userName,
  client_id: row => row.clientId,
  app_name: row => row.appName,
  sid: row => row.sid,
  ip: row => row.ip,
  details: row => row.details && JSON.stringify(row.details),
};
// With a byte order mark: without it, Excel reads no accents.
const HEADER = `\uFEFF${csvLine(Object.keys(COLUMNS))}`;
const lineOfRow = (row: AuditRow): string =>
  csvLine(Object.values(COLUMNS).map(cellOf => cellOf(row)));

const nameOfToday = (): string => `author-audit-${new Date().toISOString().slice(0, 10)}.csv`;

/** Some of the events of a search. With `older`, there are more below that id. */
type Part = Awaited<ReturnType<AuditReader['page']>>;

/** The first and the last id that a file must have. */
interface Ends {
  newest: string;
  oldest: string;
}

/** What its event says that was exported. */
const filtersOf = (search: Search) => ('ownOf' in search ? { own: true } : search);

// An answer with HTTP/1.0 ends where its connection does, also when that was cut.
const NEEDS_HTTP_1_1 = {
  title: 'The file cannot be sent',
  text:
    'With HTTP/1.0, a file that was cut would look whole. Make the proxy in front of this server ' +
    'use HTTP/1.1, and try again.',
};

/**
 * Sends the events of a search as a CSV. The file is evidence: either it is whole, or the browser
 * gets an error or a download that failed.
 */
@Injectable()
export class AuditExport {
  constructor(
    private readonly events: AuditReader,
    @Inject(PG_POOL) private readonly pool: Pool,
  ) {}

  /**
   * Records the export, then sends every event of `search` that is there now, as `view` shows it.
   * Whatever fails before the first byte is thrown with nothing sent. After it, the connection is cut
   * and the error is thrown too, for the log.
   */
  async send(
    res: Response,
    search: Search,
    { user, sid }: Pick<Viewer, 'user' | 'sid'>,
    view: (row: AuditRow) => AuditRow = row => row,
  ): Promise<void> {
    if (res.req.httpVersion === '1.0') throw new PageException(505, NEEDS_HTTP_1_1);
    const ends = await this.endsOf(search);
    await inTransaction(this.pool, client =>
      recordEvent(client, {
        ...{ action: 'audit.exported', actorId: user.id, sid },
        userId: 'ownOf' in search ? search.ownOf : undefined,
        details: { filters: filtersOf(search), last: ends?.newest ?? null },
      }),
    );
    const first = ends === undefined ? { rows: [] } : await this.firstPart(search, ends);
    res.writeHead(200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': `attachment; filename="${nameOfToday()}"`,
    });
    try {
      // The iterable itself and not a stream of it, which would read one part ahead.
      await pipeline(this.textOf(search, first, ends, view), res);
    } catch (error) {
      // The browser left, or the server is closing: neither is a failure.
      if ((error as { code?: unknown }).code !== 'ERR_STREAM_PREMATURE_CLOSE') throw error;
    }
  }

  /** Undefined when there are no events. Read before the export is one itself. */
  private async endsOf(search: Search): Promise<Ends | undefined> {
    const newest = await this.events.newest(search);
    const oldest = await this.events.oldest(search);
    return newest === undefined || oldest === undefined ? undefined : { newest, oldest };
  }

  private firstPart(search: Search, ends: Ends): Promise<Part> {
    return this.read(search, ends, String(BigInt(ends.newest) + 1n));
  }

  /**
   * The next events below `before`. Throws when it is the last part and the oldest event is not in it:
   * the pruning deletes from that end, also during an export.
   */
  private async read(search: Search, { oldest }: Ends, before: string): Promise<Part> {
    const part = await this.events.page(search, ROWS, before);
    const last = part.rows.at(-1)?.id;
    // Not "is another one": a transaction that was under way may have added one below it.
    if (part.older === undefined && (last === undefined || BigInt(last) > BigInt(oldest))) {
      throw new Error('Events were deleted during their export');
    }
    return part;
  }

  /** Reads each part when the one before is on its way, and holds no connection in between. */
  private async *textOf(
    search: Search,
    first: Part,
    ends: Ends | undefined,
    view: (row: AuditRow) => AuditRow,
  ): AsyncGenerator<string> {
    const linesOf = ({ rows }: Part): string => rows.map(row => lineOfRow(view(row))).join('');
    yield HEADER + linesOf(first);
    if (ends === undefined) return;
    let { older } = first;
    while (older !== undefined) {
      const part = await this.read(search, ends, older);
      yield linesOf(part);
      ({ older } = part);
    }
  }
}
