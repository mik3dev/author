import { type ExecutionContext, Inject, Injectable } from '@nestjs/common';
import { ThrottlerGuard, type ThrottlerLimitDetail } from '@nestjs/throttler';
import type { Request } from 'express';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { logEvent } from '../events.js';
import { formField } from '../http/params.js';
import { readSsoCookie } from '../sso/cookie.js';
import { SsoService } from '../sso/sso.service.js';
import { parseEmail } from '../users/users.repository.js';

/** Per address, for `@Throttle()` on the routes that use these guards. */
export const LOGIN_IP_LIMIT = { default: { limit: 10, ttl: 60_000 } };
const ACCOUNT_LIMIT = { name: 'account', limit: 10, ttl: 15 * 60_000 };

/**
 * Adapted from the library example's `src/auth/login-throttler.guard.ts`: one budget per IP, then
 * one per account, so that guessing one password from many addresses is bounded too. Over either,
 * the same answer: it does not say which one.
 *
 * Trade-off: anyone can spend the budget of an account they do not own, and so keep its owner from
 * logging in for 15 minutes at a time. Sessions that are already open are not affected.
 *
 * ponytail: the counters are in the memory of this process, so a restart clears them and each
 * replica has its own. With more than one replica, give ThrottlerModule a shared storage.
 */
@Injectable()
export class LoginThrottlerGuard extends ThrottlerGuard {
  /** When each block that was logged ends, by the key of its counter. */
  private blocks: ReadonlyMap<string, number> = new Map();

  override async canActivate(context: ExecutionContext): Promise<boolean> {
    if (!(await super.canActivate(context))) return false;
    const account = await this.accountOf(context.switchToHttp().getRequest<Request>());
    if (account === undefined) return true; // no account to guess
    return this.handleRequest({
      context,
      limit: ACCOUNT_LIMIT.limit,
      ttl: ACCOUNT_LIMIT.ttl,
      blockDuration: ACCOUNT_LIMIT.ttl,
      throttler: ACCOUNT_LIMIT,
      getTracker: () => account,
      generateKey: (ctx, tracker, name) => this.generateKey(ctx, tracker, name), // hashes it
    });
  }

  protected override async throwThrottlingException(
    context: ExecutionContext,
    detail: ThrottlerLimitDetail,
  ): Promise<void> {
    this.logNewBlock(detail);
    return super.throwThrottlingException(context, detail);
  }

  /** One event per block, not per refused request: the storage does not say which one began it. */
  private logNewBlock({ key, ttl, timeToBlockExpire }: ThrottlerLimitDetail): void {
    const now = Date.now();
    const end = now + timeToBlockExpire * 1000; // rounded up to a second
    // The next block of a key ends at least a whole `ttl` later than this one.
    if (end < (this.blocks.get(key) ?? 0) + ttl / 2) return;
    this.blocks = new Map([...this.blocks].filter(([, ends]) => ends > now)).set(key, end);
    logEvent('login.failed', { reason: 'throttled' });
  }

  /** Whose account the request is about. */
  protected async accountOf(request: Request): Promise<string | undefined> {
    return parseEmail(formField(request.body, 'email'));
  }
}

/** The same limits for replacing a temporary password: there the account is the session's. */
@Injectable()
export class PasswordChangeThrottlerGuard extends LoginThrottlerGuard {
  @Inject(SsoService) private readonly sso!: SsoService;
  @Inject(SERVER_CONFIG) private readonly config!: ServerConfig;

  protected override async accountOf(request: Request): Promise<string | undefined> {
    return (await this.sso.findRestricted(readSsoCookie(request, this.config)))?.userId;
  }
}
