import { Inject, Injectable, Logger, type OnApplicationShutdown } from '@nestjs/common';
import type { Pool } from 'pg';
import { PG_POOL } from '../db/pool.js';
import type { Fields } from '../events.js';
import type { Action, AuditEvent } from './audit-event.js';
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

// What anybody can make in quantity, from many addresses. The other failures of a login come after
// the limits of the account.
const ANONYMOUS = new Set(['unknown_user', 'busy', 'throttled']);
const ANONYMOUS_AN_HOUR = 1000;
// What somebody who is signed in, or an app, can repeat with a script.
const REPEATABLE = new Set<Action>(['refresh.reused', 'code.replayed', 'console.refused']);
// More than an hour of the anonymous ones, and a few MB.
const MAX_WAITING = 2000;
// Closing waits up to 5 s for the requests, and compose.yaml kills the process after 15.
const CLOSE_GRACE_MS = 3000;

const logger = new Logger('Audit');

/**
 * The warnings: events that nothing else depends on. They are written on their own and no answer
 * waits for them, neither here nor for a connection: they take one at most, one after the other.
 *
 * What the table does not take goes to the log all the same. The limits are in the memory of this
 * process, like those of the login.
 */
@Injectable()
export class AuditLog implements OnApplicationShutdown {
  private readonly cap = new HourlyCap(ANONYMOUS_AN_HOUR);
  private readonly repeats = new OnceAMinute();
  /** Ends, and never fails, when the last one is written or has failed. */
  private last: Promise<void> = Promise.resolve();
  private waiting = 0;
  private givenUp = false;

  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  /** Returns at once. `extra` goes to the log line only. */
  warn(event: Warning, extra: Fields = {}): void {
    const noted: Noted = { event, extra, ip: requestAddress(), at: new Date() };
    const decision = this.decide(event, noted.at.getTime());
    if (decision === 'store') return this.enqueue(noted);
    logUnstored(noted);
    if (decision === 'skip') return;
    const skipped: Warning = { action: 'login.failures-skipped', reason: 'too_many' };
    this.enqueue({ ...noted, event: skipped, extra: {} });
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
    const timer = setTimeout(() => {
      this.givenUp = true;
    }, CLOSE_GRACE_MS);
    await this.settled();
    clearTimeout(timer);
  }

  private decide(
    { action, reason, userId, clientId }: Warning,
    nowMs: number,
  ): 'store' | 'say-so' | 'skip' {
    if (action === 'login.failed' && ANONYMOUS.has(reason)) return this.cap.take(nowMs);
    if (!REPEATABLE.has(action)) return 'store';
    return this.repeats.take(`${action} ${userId} ${clientId}`, nowMs) ? 'store' : 'skip';
  }

  private enqueue(noted: Noted): void {
    if (this.waiting >= MAX_WAITING) return this.lose(noted, 'too many waiting');
    this.waiting += 1;
    this.last = this.last.then(async () => {
      await this.store(noted);
      this.waiting -= 1;
    });
  }

  /** Never throws. */
  private async store(noted: Noted): Promise<void> {
    if (this.givenUp) return this.lose(noted, 'closing');
    const { event, ip, extra } = noted;
    try {
      logStored(await insertEventFrom(this.pool, event, ip), extra);
    } catch (error) {
      const code = (error as { code?: unknown } | undefined)?.code;
      this.lose(noted, typeof code === 'string' ? code : 'no code');
    }
  }

  /** `why` is the code of an error or a word of ours: the message may repeat a value. */
  private lose(noted: Noted, why: string): void {
    logUnstored(noted);
    logger.error(`The audit table does not have ${noted.event.action} (${why})`);
  }
}
