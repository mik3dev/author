import {
  Inject,
  Injectable,
  Logger,
  type OnApplicationBootstrap,
  type OnModuleDestroy,
} from '@nestjs/common';
import type { Pool } from 'pg';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { inTransaction, limited, PG_POOL, REPLY_MS } from './pool.js';

const EVERY_MS = 60 * 60_000;
// For what a request has used and is still working with. A refresh stores its new token right after
// it used the old one: until then the old one, expired or not, is how a logout or "disable user"
// finds the family. An exchange uses the code first, and links its tokens to it at the end.
const UNDER_WAY_MS = 5 * 60_000;
// No request waits for it, and the first run after a long stop has much to delete. All the tables
// together stay below the hour, so that a run is over when the next one is due.
const DELETE_LIMIT_MS = 5 * 60_000;

const logger = new Logger('Prune');

/** The rows of `table` to delete: those for which `due` holds. */
interface Rule {
  table: string;
  key: string;
  due: string;
  values: number[];
}

/** What nobody can need any more. Of what was used or revoked, that includes noticing a replay. */
function rules(nowMs: number, refreshMaxSec: number): Rule[] {
  const expired = { due: 'expires_at <= $1', values: [nowMs] };
  const underWay = nowMs - UNDER_WAY_MS;
  return [
    { table: 'authorization_requests', key: 'id', ...expired },
    { table: 'revoked_jtis', key: 'jti', ...expired },
    {
      table: 'refresh_tokens',
      key: 'token_hash',
      due: 'expires_at <= $1 AND (consumed_at IS NULL OR consumed_at <= $2)',
      values: [nowMs, underWay],
    },
    // The rest after the refresh tokens, to go in the same run as the last of theirs.
    // A replay of a used code revokes what it produced, while any of that lives. Its age does not
    // tell: the lifetimes in the configuration may have been others when the tokens were issued.
    {
      table: 'authorization_codes',
      key: 'code_hash',
      due: `expires_at <= $1 AND (used_at IS NULL OR used_at <= $2)
              AND coalesce(access_expires_at, 0) <= $1
              AND NOT EXISTS (SELECT FROM refresh_tokens r WHERE r.family_id = t.family_id)`,
      values: [nowMs, underWay],
    },
    // An expired session still ends something: a logout after the same user signs in again, and the
    // login of another user in that browser, find the refresh tokens of the day before through it.
    {
      table: 'sso_sessions',
      key: 'sid',
      due: 'expires_at <= $1 AND NOT EXISTS (SELECT FROM refresh_tokens r WHERE r.sid = t.sid)',
      values: [nowMs],
    },
    {
      table: 'revoked_families',
      key: 'family_id',
      due: `revoked_at <= $1 AND NOT EXISTS
              (SELECT FROM refresh_tokens r WHERE r.family_id = t.family_id)`,
      values: [nowMs - refreshMaxSec * 1000],
    },
  ];
}

/**
 * Never waits for a row: other transactions lock several of these at once, in an order of their own,
 * and waiting while holding others is how a deadlock starts. What is locked goes in the next run.
 */
const deletion = ({ table, key, due }: Rule): string =>
  `WITH due AS (SELECT ${key} FROM ${table} t WHERE ${due} FOR UPDATE SKIP LOCKED)
   DELETE FROM ${table} t USING due WHERE t.${key} = due.${key}`;

/** In a transaction of its own, for a limit that the connection does not keep. */
const deleteDue = (pool: Pool, rule: Rule): Promise<void> =>
  inTransaction(pool, async client => {
    await client.query(`SELECT set_config('statement_timeout', $1, true)`, [
      String(DELETE_LIMIT_MS),
    ]);
    await client.query(limited(deletion(rule), DELETE_LIMIT_MS + REPLY_MS, rule.values));
  });

const codeOf = (error: unknown): string => {
  const code = (error as { code?: unknown } | undefined)?.code;
  return typeof code === 'string' ? code : 'no code';
};

/** Deletes old rows, each table on its own. Never throws: a failure is logged, for the next run. */
export async function prune(pool: Pool, nowMs: number, refreshMaxSec: number): Promise<void> {
  for (const rule of rules(nowMs, refreshMaxSec)) {
    try {
      await deleteDue(pool, rule);
    } catch (error) {
      // The code only: the message may name the host or repeat a value.
      logger.error(`Pruning ${rule.table} failed (${codeOf(error)})`);
    }
  }
}

/** Prunes at every start, because a server may never run for an hour, and then every hour. */
@Injectable()
export class Pruner implements OnApplicationBootstrap, OnModuleDestroy {
  private timer: NodeJS.Timeout | undefined;
  private running: Promise<void> | undefined;

  constructor(
    @Inject(PG_POOL) private readonly pool: Pool,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'ttl'>,
  ) {}

  /** Returns at once: the start does not wait for it. */
  onApplicationBootstrap(): void {
    this.run();
    this.timer = setInterval(() => this.run(), EVERY_MS).unref();
  }

  /** Before the pool ends, which is in the last of the shutdown hooks (`DbModule`). */
  async onModuleDestroy(): Promise<void> {
    clearInterval(this.timer);
    await this.running;
  }

  private run(): void {
    this.running ??= prune(this.pool, Date.now(), this.config.ttl.refreshMaxSec).finally(() => {
      this.running = undefined;
    });
  }
}
