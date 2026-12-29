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

const EVERY_MS = 5 * 60_000;
// The one table that anybody can fill, with rows that live 10 minutes: it is pruned in every run.
const EVERY_RUN = 'authorization_requests';
// The others in one run of so many, which is every hour.
const RUNS_PER_FULL = 12;
// For what a request has used and is still working with. A refresh stores its new token right after
// it used the old one, which may expire in between: until then the old one is how a logout or
// "disable user" finds the family. An exchange uses the code first, and links its tokens to it at
// the end.
const UNDER_WAY_MS = 5 * 60_000;
// No request waits for it, and the first run after a long stop has much to delete. All the tables
// together stay below the hour, so that a full run is over when the next one is due.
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
    // A family goes as a whole, with its last token. A replay of any used one ends the family, while
    // another of its tokens may be good. The first condition only lets Postgres use an index.
    {
      table: 'refresh_tokens',
      key: 'token_hash',
      due: `expires_at <= $1 AND NOT EXISTS
              (SELECT FROM refresh_tokens r WHERE r.family_id = t.family_id AND r.expires_at > $1)`,
      values: [underWay],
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
    // Also those of another session of the same browser, which may only have the cookie of this one.
    {
      table: 'sso_sessions',
      key: 'sid',
      due: `expires_at <= $1 AND NOT EXISTS
              (SELECT FROM sso_sessions s JOIN refresh_tokens r ON r.sid = s.sid
                WHERE s.browser_id = t.browser_id)`,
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

/**
 * Deletes old rows, each table on its own, or only those of one table. Never throws: a failure is
 * logged, for the next run. Starts no other table once `stop` is aborted.
 */
export async function prune(
  pool: Pool,
  nowMs: number,
  refreshMaxSec: number,
  { only, stop }: { only?: string; stop?: AbortSignal } = {},
): Promise<void> {
  const due = rules(nowMs, refreshMaxSec);
  for (const rule of only === undefined ? due : due.filter(({ table }) => table === only)) {
    if (stop?.aborted) return;
    try {
      await deleteDue(pool, rule);
    } catch (error) {
      // The code only: the message may name the host or repeat a value.
      logger.error(`Pruning ${rule.table} failed (${codeOf(error)})`);
    }
  }
}

/**
 * Prunes everything at every start, because a server may never run for an hour, and then every hour;
 * the authorization requests every 5 minutes. One timer for both, so that no two runs overlap.
 */
@Injectable()
export class Pruner implements OnApplicationBootstrap, OnModuleDestroy {
  private timer: NodeJS.Timeout | undefined;
  private running: Promise<void> | undefined;
  private ticks = 0;
  private fullDue = false;
  private readonly stop = new AbortController();

  constructor(
    @Inject(PG_POOL) private readonly pool: Pool,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'ttl'>,
  ) {}

  /** Returns at once: the start does not wait for it. */
  onApplicationBootstrap(): void {
    this.tick();
    this.timer = setInterval(() => this.tick(), EVERY_MS).unref();
  }

  /**
   * Does not wait for a run: the server would go on taking requests until its end. The pool, which
   * ends in the last of the shutdown hooks (`DbModule`), waits for the table that is under way.
   */
  onModuleDestroy(): void {
    clearInterval(this.timer);
    this.stop.abort();
  }

  /** Starts a run, unless one is under way. A full one that was due then is the next. */
  private tick(): void {
    if (this.ticks++ % RUNS_PER_FULL === 0) this.fullDue = true;
    if (this.running !== undefined) return;
    const options = { only: this.fullDue ? undefined : EVERY_RUN, stop: this.stop.signal };
    this.fullDue = false;
    const { refreshMaxSec } = this.config.ttl;
    this.running = prune(this.pool, Date.now(), refreshMaxSec, options).finally(() => {
      this.running = undefined;
    });
  }
}
