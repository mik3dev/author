import {
  type CallHandler,
  type ExecutionContext,
  Injectable,
  type NestInterceptor,
} from '@nestjs/common';
import type { Response } from 'express';
import { finalize, type Observable } from 'rxjs';
import { AuditLog } from '../audit/audit-log.js';
import { PageException } from '../http/error-pages.filter.js';

const MAX_LOGINS = 50;
const RETRY_AFTER_SEC = 5;
const BUSY = {
  title: 'The server is busy',
  text: 'Too many sign-ins are waiting. Try again in a moment.',
};

/**
 * The library runs a few password hashes at a time and queues the rest, also for clients that have
 * gone. So the logins and password changes that hash or wait are counted here, all in one, and one
 * too many is refused before the user is looked up: the answer says nothing about the account.
 *
 * Not with the library's own `maxQueue`. It refuses when the hash is asked for, and by then the
 * attempt has cost the account part of its budget: a flood would lock people out. It would also
 * refuse an administrator who resets a password meanwhile.
 */
@Injectable()
export class LoginQueue {
  private logins = 0;

  constructor(private readonly audit: AuditLog) {}

  /** Throws the answer for one too many. */
  refuseWhenFull(context: ExecutionContext): void {
    if (this.logins < MAX_LOGINS) return;
    this.audit.warn({ action: 'login.failed', reason: 'busy' });
    context.switchToHttp().getResponse<Response>().setHeader('Retry-After', RETRY_AFTER_SEC);
    throw new PageException(503, BUSY);
  }

  /** Counts `login` until it ends, however it does: a client that leaves does not end it. */
  hold<T>(login: Observable<T>): Observable<T> {
    this.logins += 1;
    return login.pipe(
      finalize(() => {
        this.logins -= 1;
      }),
    );
  }
}

/** The guard of the login limits asks the queue first, but waits for more after that. */
@Injectable()
export class LoginQueueInterceptor implements NestInterceptor {
  constructor(private readonly queue: LoginQueue) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    this.queue.refuseWhenFull(context);
    return this.queue.hold(next.handle());
  }
}
