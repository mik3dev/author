import {
  type CallHandler,
  type ExecutionContext,
  Injectable,
  type NestInterceptor,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { finalize, type Observable } from 'rxjs';
import { logEvent } from '../events.js';
import { PageException } from '../http/error-pages.filter.js';

const MAX_LOGINS = 50;
const RETRY_AFTER_SEC = 5;
const BUSY = {
  title: 'The server is busy',
  text: 'Too many sign-ins are waiting. Try again in a moment.',
};

/**
 * GAP(G23): the library runs a few password hashes at a time and queues the rest without a limit,
 * also for clients that have gone. So the logins and password changes that hash or wait are counted
 * here, all in one, and one too many is refused before the user is looked up: the answer says
 * nothing about the account.
 */
@Injectable()
export class LoginQueueInterceptor implements NestInterceptor {
  private logins = 0;

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    if (this.logins >= MAX_LOGINS) {
      const http = context.switchToHttp();
      logEvent('login.failed', { reason: 'busy', ip: http.getRequest<Request>().ip });
      http.getResponse<Response>().setHeader('Retry-After', RETRY_AFTER_SEC);
      throw new PageException(503, BUSY);
    }
    this.logins += 1;
    return next.handle().pipe(
      finalize(() => {
        this.logins -= 1;
      }),
    );
  }
}
