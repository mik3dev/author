import { type ExecutionContext, Inject, Injectable } from '@nestjs/common';
import { ThrottlerException, ThrottlerGuard } from '@nestjs/throttler';
import type { Request } from 'express';
import { AuditLog } from '../audit/audit-log.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { formField } from '../http/params.js';
import { readSsoCookie } from '../sso/cookie.js';
import { SsoService } from '../sso/sso.service.js';
import { parseEmail, UsersRepository } from '../users/users.repository.js';
import { LoginQueue } from './login-queue.interceptor.js';

interface Limit {
  name: 'address' | 'account-address' | 'account';
  limit: number;
  /** Also how long a block lasts. */
  ttl: number;
}

const addressLimit = (limit: number): Limit => ({ name: 'address', limit, ttl: 60_000 });
const ACCOUNT_ADDRESS_LIMIT: Limit = { name: 'account-address', limit: 10, ttl: 15 * 60_000 };
const ACCOUNT_LIMIT: Limit = { name: 'account', limit: 200, ttl: 15 * 60_000 };
const SWEEP_MS = 60_000;

/**
 * Adapted from the library example's `src/auth/login-throttler.guard.ts`. Three budgets, in this
 * order: one per address, one per account and address, and one per account from all addresses
 * together, so that guessing one password from many of them is bounded too. A refused request
 * spends none of the later ones. Over any, the same answer: it does not say which one.
 *
 * Trade-off: the last one also refuses the owner of the account. One address cannot spend it, since
 * its own budget for the account ends long before. Somebody with some 20 addresses can, and can keep
 * the owner from logging in for as long as they go on. Sessions that are already open are not
 * affected.
 *
 * Known limit: the counters are in the memory of this process, so a restart clears them and each
 * replica has its own. With more than one replica, give ThrottlerModule a shared storage.
 */
@Injectable()
export class LoginThrottlerGuard extends ThrottlerGuard {
  @Inject(SERVER_CONFIG) protected readonly config!: ServerConfig;
  @Inject(UsersRepository) private readonly users!: UsersRepository;
  @Inject(LoginQueue) private readonly queue!: LoginQueue;
  @Inject(AuditLog) private readonly audit!: AuditLog;
  /**
   * When each block that was logged ends, by the key of its counter. Changed in place: nothing else
   * sees it, and in a flood from many addresses a copy for each new block costs more than the block.
   */
  private readonly blocks = new Map<string, number>();
  private nextSweepMs = 0;

  override async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<Request>();
    const address = await this.getTracker(request);
    await this.spend(context, addressLimit(this.config.loginLimitPerMinute), address);
    // After the address, so that a flood pays, and before the account: its owner, who tries again as
    // the page of a busy server says, must not be refused for that.
    this.queue.refuseWhenFull(context);
    const account = await this.accountOf(request);
    if (account === undefined) return true; // no account to guess
    await this.spend(context, ACCOUNT_ADDRESS_LIMIT, `${account} ${address}`);
    await this.spend(context, ACCOUNT_LIMIT, account);
    return true;
  }

  /** Counts the request, and throws when it is one too many. */
  private async spend(
    context: ExecutionContext,
    { name, limit, ttl }: Limit,
    tracker: string,
  ): Promise<void> {
    const key = this.generateKey(context, tracker, name); // hashes it
    const record = await this.storageService.increment(key, ttl, limit, ttl, name);
    if (!record.isBlocked) return;
    if (this.isNewBlock(key, ttl, record.timeToBlockExpire)) await this.logBlock(context, name);
    throw new ThrottlerException();
  }

  private async logBlock(context: ExecutionContext, limit: Limit['name']): Promise<void> {
    const request = context.switchToHttp().getRequest<Request>();
    // Without the user when the database fails: this is the only event of the block, and the request
    // is refused all the same.
    const userId = await this.accountOf(request)
      .then(account => this.userIdOf(account))
      .catch(() => undefined);
    this.audit.warn({ action: 'login.failed', reason: 'throttled', userId }, { limit });
  }

  /** For one event per block, not per refused request: the storage does not say which one began it. */
  private isNewBlock(key: string, ttl: number, timeToBlockExpire: number): boolean {
    const now = Date.now();
    const end = now + timeToBlockExpire * 1000; // rounded up to a second
    // The next block of a key ends at least a whole `ttl` later than this one.
    if (end < (this.blocks.get(key) ?? 0) + ttl / 2) return false;
    this.forgetEnded(now);
    this.blocks.set(key, end);
    return true;
  }

  /** At most once a minute, because it looks at all of them. */
  private forgetEnded(now: number): void {
    if (now < this.nextSweepMs) return;
    this.nextSweepMs = now + SWEEP_MS;
    for (const [key, end] of this.blocks) if (end <= now) this.blocks.delete(key);
  }

  /** Whose account the request is about. */
  protected async accountOf(request: Request): Promise<string | undefined> {
    return parseEmail(formField(request.body, 'email'));
  }

  /** For the log: the account may be a password, typed into the wrong field. */
  protected async userIdOf(account: string | undefined): Promise<string | undefined> {
    return (await this.users.findByEmail(account))?.id;
  }
}

/** The same limits for replacing a temporary password: there the account is the session's. */
@Injectable()
export class PasswordChangeThrottlerGuard extends LoginThrottlerGuard {
  @Inject(SsoService) private readonly sso!: SsoService;

  protected override async accountOf(request: Request): Promise<string | undefined> {
    return (await this.sso.findRestricted(readSsoCookie(request, this.config)))?.userId;
  }

  protected override async userIdOf(account: string | undefined): Promise<string | undefined> {
    return account;
  }
}
