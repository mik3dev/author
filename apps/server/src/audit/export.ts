import { pipeline } from 'node:stream/promises';
import { type ExecutionContext, Inject, Injectable, Logger } from '@nestjs/common';
import type { Response } from 'express';
import type { Pool } from 'pg';
import { inTransaction, PG_POOL } from '../db/pool.js';
import { PageException } from '../http/error-pages.filter.js';
import type { Viewer, ViewerRequest } from '../sso/admin.guard.js';
import { AuditReader, type AuditRow, type Search } from './audit.reader.js';
import { csvLine } from './csv.js';
import { recordEvent } from './record.js';

/**
 * For `@Throttle`, on the export of the audit page: 10 a minute and address. Not `pageLimit`, which
 * gives each address more than one budget, by headers that whoever asks can choose. That keeps other
 * sites from using up the one of their readers, and here `CsrfGuard` refuses them before they count.
 */
export const EXPORT_LIMIT = {
  default: {
    limit: 10,
    ttl: 60_000,
    generateKey: (_: ExecutionContext, address: string) => `audit-export-${address}`,
  },
};

/**
 * The same for one's own activity, but for each user: anybody has that export, and by address they
 * could keep the auditors there from theirs. `AdminGuard` is global, so it runs before this counts:
 * it has read the user from the session, and refused who has none.
 */
export const OWN_EXPORT_LIMIT = {
  default: {
    limit: 10,
    ttl: 60_000,
    generateKey: (context: ExecutionContext) =>
      `own-export-${context.switchToHttp().getRequest<ViewerRequest>().viewer.user.id}`,
  },
};

/**
 * How long a browser may take nothing: each one holds a part in the memory. Long, because one that
 * reads steadily seems to stop: Node hears of it only when the kernel has freed a large piece of its
 * buffer. At 10 KiB/s on Linux that took 97 seconds.
 */
const STALLED_MS = 5 * 60_000;
/** What it has to take in that time. As much as a response buffers, or nobody would see it taken. */
const SLICE_BYTES = 64 * 1024;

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
const HEADER = Buffer.from(`\uFEFF${csvLine(Object.keys(COLUMNS))}`);
const lineOfRow = (row: AuditRow): string =>
  csvLine(Object.values(COLUMNS).map(cellOf => cellOf(row)));

const nameOfToday = (): string => `author-audit-${new Date().toISOString().slice(0, 10)}.csv`;

/** Some lines of the file. With `older`, there are more, of the events below that id. */
interface Part {
  lines: Buffer;
  older?: string;
}

/** Two events that a file must have: its first one, and the one that the pruning would delete first. */
interface Ends {
  newest: string;
  oldest: string;
}
type View = (row: AuditRow) => AuditRow;

/** What its event says that was exported. */
const filtersOf = (search: Search) => ('ownOf' in search ? { own: true } : search);

// An answer with HTTP/1.0 ends where its connection does, also when that was cut.
const NEEDS_HTTP_1_1 = {
  title: 'The file cannot be sent',
  text:
    'With HTTP/1.0, a file that was cut would look whole. Make the proxy in front of this server ' +
    'use HTTP/1.1, and try again.',
};

const logger = new Logger('Audit');

/** The same in pieces. `onTaken` is called whenever it goes on: the browser has taken some. */
async function* inSlices(parts: AsyncIterable<Buffer>, onTaken: () => void) {
  for await (const part of parts) {
    onTaken(); // the time to read a part is not that of the browser
    for (let at = 0; at < part.length; at += SLICE_BYTES) {
      yield part.subarray(at, at + SLICE_BYTES);
      onTaken();
    }
  }
}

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
    view: View = row => row,
  ): Promise<void> {
    if (res.req.httpVersion === '1.0') {
      logger.warn(
        'An export was refused: the proxy in front of this server uses HTTP/1.0. ' +
          'Make it use HTTP/1.1, in nginx with "proxy_http_version 1.1"',
      );
      throw new PageException(505, NEEDS_HTTP_1_1);
    }
    const ends = await this.endsOf(search);
    await inTransaction(this.pool, client =>
      recordEvent(client, {
        ...{ action: 'audit.exported', actorId: user.id, sid },
        userId: 'ownOf' in search ? search.ownOf : undefined,
        details: { filters: filtersOf(search), last: ends?.newest ?? null },
      }),
    );
    const parts = this.partsOf(search, ends, view);
    await parts.next(); // reads the first one
    res.writeHead(200, {
      'Content-Type': 'text/csv; charset=utf-8',
      'Content-Disposition': `attachment; filename="${nameOfToday()}"`,
    });
    const stalled = setTimeout(() => res.destroy(), STALLED_MS);
    try {
      // The iterable itself and not a stream of it, which would read one part ahead.
      await pipeline(
        inSlices(parts, () => stalled.refresh()),
        res,
      );
    } catch (error) {
      // The browser left or takes nothing, or the server is closing: none of them is a failure.
      if ((error as { code?: unknown }).code !== 'ERR_STREAM_PREMATURE_CLOSE') throw error;
    } finally {
      clearTimeout(stalled);
    }
  }

  /** Undefined when there are no events. Read before the export is one itself. */
  private async endsOf(search: Search): Promise<Ends | undefined> {
    const newest = await this.events.newest(search);
    const oldest = await this.events.oldest(search);
    return newest === undefined || oldest === undefined ? undefined : { newest, oldest };
  }

  /**
   * The next events below `before`. Throws when it is the last part and the pruning has deleted some
   * meanwhile. Asked after the reading, because what is there then was there all the time.
   */
  private async read(search: Search, { oldest }: Ends, view: View, before: string): Promise<Part> {
    const { rows, older } = await this.events.page(search, ROWS, before);
    if (older === undefined && !(await this.events.has(oldest))) {
      throw new Error('Events were deleted during their export');
    }
    return { lines: Buffer.from(rows.map(row => lineOfRow(view(row))).join('')), older };
  }

  /**
   * The bytes of the file. First none, when the first part is read: nobody else has to hold it. Reads
   * each of the others when the one before is on its way, with no connection in between.
   */
  private async *partsOf(
    search: Search,
    ends: Ends | undefined,
    view: View,
  ): AsyncGenerator<Buffer> {
    if (ends === undefined) {
      yield Buffer.alloc(0);
      yield HEADER;
      return;
    }
    let part = await this.read(search, ends, view, String(BigInt(ends.newest) + 1n));
    yield Buffer.alloc(0);
    yield HEADER;
    yield part.lines;
    while (part.older !== undefined) {
      part = await this.read(search, ends, view, part.older);
      yield part.lines;
    }
  }
}
