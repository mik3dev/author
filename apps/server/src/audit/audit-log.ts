import { Inject, Injectable, Logger, type OnApplicationShutdown } from '@nestjs/common';
import { DatabaseError, type Pool, type PoolClient } from 'pg';
import { codeOf, PG_POOL } from '../db/pool.js';
import type { Fields } from '../events.js';
import type { Action, AuditEvent, StoredEvent } from './audit-event.js';
import { HourlyCap, OnceAMinute } from './limits.js';
import { insertEventFrom, logStored, logUnstored } from './record.js';
import { requestAddress } from './request-address.js';

/** What failed, and why. */
type Warning = AuditEvent & { reason: string };

/** A warning, with what has to be read while its request is there. */
interface Noted {
  event: Warning;
  extra: Fields;
  ip: string | undefined;
  at: Date;
}

// What anybody can make in quantity: at 30 logins a minute, one address reaches the 1,000 in about 34
// minutes. The other failures of a login come after the limits of the account.
const ANONYMOUS = new Set(['unknown_user', 'busy', 'throttled']);
const ANONYMOUS_AN_HOUR = 1000;
// What somebody who is signed in, or an app, can repeat with a script.
const REPEATABLE = new Set<Action>(['refresh.reused', 'code.replayed', 'console.refused']);
// More than an hour of the anonymous ones, and a few MB.
const MAX_WAITING = 2000;
// Closing waits up to 5 s for the requests before this, and after it up to 5 s for a connection that
// is being opened. compose.yaml kills the process after 15.
const CLOSE_GRACE_MS = 3000;

const logger = new Logger('Audit');

/** What counts as the same, for one that is written once a minute. */
const keyOf = ({ action, userId, clientId }: Warning): string => `${action} ${userId} ${clientId}`;

/**
 * The lines of an event that did not get its row, or for which nobody knows. `why` is the code of an
 * error or a word of ours: the message of an error may repeat a value.
 */
function logLost(noted: Noted, has: 'does not have' | 'may not have', why: string): void {
  logUnstored(noted);
  logger.error(`The audit table ${has} ${noted.event.action} (${why})`);
}

/** Only an answer of Postgres says that there is no row. Without one, it may have been committed. */
function logFailed(noted: Noted, error: unknown): void {
  const has = error instanceof DatabaseError ? 'does not have' : 'may not have';
  logLost(noted, has, codeOf(error) ?? 'no code');
}

/**
 * The warnings: events that nothing else depends on. They are written on their own and no answer
 * waits for them, neither here nor for a connection: they take one at most, one after the other.
 *
 * What the table does not take goes to the log all the same. A stored event that had to wait has the
 * time at which it was written, because the clock of the table is that of Postgres. One that was lost
 * keeps the time of its warning.
 *
 * The limits are in the memory of this process, like those of the login.
 */
@Injectable()
export class AuditLog implements OnApplicationShutdown {
  private readonly cap = new HourlyCap(ANONYMOUS_AN_HOUR);
  private readonly repeats = new OnceAMinute();
  /** Ends, and never fails, when the last one is written or has failed. */
  private last: Promise<void> = Promise.resolve();
  /**
   * What has no line yet, the oldest first, also the one that is being written. Whoever takes an
   * event out logs it. Changed in place: nothing else sees it.
   */
  private readonly waiting = new Set<Noted>();
  private writing: { noted: Noted; client: PoolClient } | undefined;
  private closed = false;

  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  /** Returns at once. `extra` goes to the log line only. */
  warn(event: Warning, extra: Fields = {}): void {
    const noted: Noted = { event, extra, ip: requestAddress(), at: new Date() };
    const decision = this.decide(event, noted.at.getTime());
    if (decision === 'store') return this.enqueue(noted);
    logUnstored(noted);
    if (decision === 'skip') return;
    const skipped: Warning = { action: 'login.failures-skipped', reason: 'too_many' };
    // Without the address: whoever came next may have nothing to do with the others.
    this.enqueue({ ...noted, event: skipped, extra: {}, ip: undefined });
  }

  /** When everything warned about so far is written or has failed. */
  settled(): Promise<void> {
    return this.last;
  }

  /**
   * In this hook and not in `beforeApplicationShutdown`: Nest calls that one before it closes the
   * HTTP server, and a request that is still under way may warn about something. The pool ends in
   * the same hook, but after this: Nest calls the global modules in the opposite order of the
   * imports of `AppModule`, where `DbModule` is the first.
   */
  async onApplicationShutdown(): Promise<void> {
    const deadline = Promise.withResolvers<void>();
    const timer = setTimeout(() => {
      this.giveUp();
      deadline.resolve();
    }, CLOSE_GRACE_MS);
    // More than once when a request that was cut warns about something meanwhile.
    while (this.waiting.size > 0) await Promise.race([this.settled(), deadline.promise]);
    clearTimeout(timer);
    this.closed = true;
  }

  /**
   * Logs all that waits, before somebody kills the process. Also cuts the connection of the insert
   * under way, or the pool would wait for it: Postgres may still go on with it, and store the event.
   */
  private giveUp(): void {
    this.closed = true;
    const { writing } = this;
    for (const noted of this.waiting) {
      const has = noted === writing?.noted ? 'may not have' : 'does not have';
      this.finish(noted, () => logLost(noted, has, 'closing'));
    }
    void writing?.client.end();
  }

  private decide(event: Warning, nowMs: number): 'store' | 'say-so' | 'skip' {
    const { action, reason } = event;
    if (action === 'login.failed' && ANONYMOUS.has(reason)) return this.cap.take(nowMs);
    if (!REPEATABLE.has(action)) return 'store';
    return this.repeats.take(keyOf(event), nowMs) ? 'store' : 'skip';
  }

  private enqueue(noted: Noted): void {
    if (this.closed) return logLost(noted, 'does not have', 'closing');
    if (this.waiting.size >= MAX_WAITING) {
      this.letTheNextOne(noted);
      return logLost(noted, 'does not have', 'too many waiting');
    }
    this.waiting.add(noted);
    this.last = this.last.then(() => this.store(noted));
  }

  /**
   * One that the table did not take must not keep the next of its minute out. When nobody knows
   * whether it did, two in a minute are better than none.
   */
  private letTheNextOne({ event, at }: Noted): void {
    this.repeats.giveBack(keyOf(event), at.getTime());
  }

  /** Never throws: one that did would end the recording for good. */
  private async store(noted: Noted): Promise<void> {
    let log: () => void;
    try {
      const stored = await this.insert(noted);
      if (stored === undefined) return;
      log = () => logStored(stored, noted.extra);
    } catch (error) {
      this.letTheNextOne(noted);
      log = () => logFailed(noted, error);
    }
    this.finish(noted, log);
  }

  /** Undefined when it was given up before it began. */
  private async insert(noted: Noted): Promise<StoredEvent | undefined> {
    if (!this.waiting.has(noted)) return undefined;
    const client = await this.pool.connect();
    // Without a listener, a lost connection would end the process. The query fails and reports it.
    const onError = (): void => undefined;
    client.on('error', onError);
    let failed = true;
    try {
      if (!this.waiting.has(noted)) return undefined;
      this.writing = { noted, client };
      const stored = await insertEventFrom(client, noted.event, noted.ip);
      failed = false;
      return stored;
    } finally {
      this.writing = undefined;
      client.off('error', onError);
      client.release(failed); // closes one that failed
    }
  }

  /** Logs an event that waited, once: when it waits no more, its line is there already. */
  private finish(noted: Noted, log: () => void): void {
    if (!this.waiting.delete(noted)) return;
    try {
      log();
    } catch {
      // The log itself failed, so there is nowhere to say it. The next ones must go on.
    }
  }
}
