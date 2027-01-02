import {
  type DynamicModule,
  Global,
  Inject,
  Logger,
  Module,
  type OnApplicationShutdown,
} from '@nestjs/common';
import { Pool, type PoolClient, type QueryConfig, type QueryResult, type QueryResultRow } from 'pg';

/** Injection token of the app's Postgres pool. */
export const PG_POOL = Symbol('PG_POOL');

// Without a limit, a server that accepts the socket and says nothing hangs boot and requests.
const CONNECT_TIMEOUT_MS = 5000;
// Nor may a locked table keep a request waiting. Postgres ends the statement: if only the client gave
// up, it would go on there, and each new request would add one more connection.
const STATEMENT_TIMEOUT_MS = 10_000;
/**
 * How much longer than Postgres the client waits: past that, the connection was dropped without a
 * word. It is closed then, which `pool.query` does by itself.
 */
export const REPLY_MS = 1000;
/** For `limited`, in place of none: `pg` takes 0 for "not set", and a timer takes no more. */
export const NO_LIMIT_MS = 2 ** 31 - 1;

const logger = new Logger('Postgres');

/** The code of an error, for the log: its message may name the host or repeat a value. */
export function codeOf(error: unknown): string | undefined {
  const code = (error as { code?: unknown } | undefined)?.code;
  return typeof code === 'string' ? code : undefined;
}

/** What can run a query: the pool, or the client of a transaction. */
export interface Querier {
  query<R extends QueryResultRow = QueryResultRow>(
    text: string,
    values?: unknown[],
  ): Promise<QueryResult<R>>;
}

export function createPool(url: string): Pool {
  const pool = new Pool({
    connectionString: url,
    connectionTimeoutMillis: CONNECT_TIMEOUT_MS,
    statement_timeout: STATEMENT_TIMEOUT_MS,
    query_timeout: STATEMENT_TIMEOUT_MS + REPLY_MS,
  });
  // An idle client error must not crash the process; constant message, no details.
  pool.on('error', () => logger.warn('Postgres idle client error'));
  return pool;
}

/**
 * A query with a time limit of its own, in place of the one of the pool. Only on this side: the
 * caller also sets `statement_timeout`, or Postgres ends it at the limit of the pool.
 */
export function limited(text: string, limitMs: number, values?: unknown[]): QueryConfig {
  // `pg` reads `query_timeout` per query, but @types/pg only declares it on the client.
  const config: QueryConfig & { query_timeout: number } = { text, values, query_timeout: limitMs };
  return config;
}

// What each transaction under way does after its commit. The pool gives a client out again and again:
// it is only here while `inTransaction` has it.
const afterCommits = new WeakMap<PoolClient, (() => void)[]>();

/**
 * Runs once the transaction that `inTransaction` opened on `client` has committed. Throws outside of
 * one, and that is also where these callbacks run. `run` must be synchronous: nobody waits for it, so
 * the rejection of an async one would be lost.
 */
export function afterCommit(client: PoolClient, run: () => void): void {
  const waiting = afterCommits.get(client);
  if (waiting === undefined) throw new Error('this client is in no transaction of inTransaction');
  waiting.push(run);
}

/** The change is saved: one that throws must not report it as failed, nor keep the others from running. */
function runAfterCommit(callbacks: (() => void)[]): void {
  for (const callback of callbacks) {
    try {
      callback();
    } catch {
      // Constant message: the error may hold anything.
      logger.error('A callback after a commit failed');
    }
  }
}

/**
 * Runs `run` in one transaction. Read committed: after waiting for a lock it sees the new data.
 * When it fails at COMMIT, nobody knows whether the transaction happened.
 */
export async function inTransaction<T>(
  pool: Pool,
  run: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  // The pool listens to idle clients only: without a listener, a connection lost between two
  // queries would end the process. The next query fails and reports it.
  const onError = (): void => undefined;
  client.on('error', onError);
  const waiting: (() => void)[] = [];
  afterCommits.set(client, waiting);
  let failed = true;
  try {
    await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    const result = await run(client);
    const { command } = await client.query('COMMIT');
    failed = false;
    afterCommits.delete(client); // it is over: one more callback would never run
    // After a query that failed, and whose error `run` caught, Postgres answers ROLLBACK.
    if (command === 'COMMIT') runAfterCommit(waiting);
    return result;
  } finally {
    afterCommits.delete(client);
    client.off('error', onError);
    // A failed client is closed, which also rolls its transaction back.
    client.release(failed);
  }
}

const MANY_MS = 5 * 60_000;

/**
 * For a change to as many rows as there are, which must not fail because they are many. It waits for
 * others no longer than any other query, or a few of these would keep every connection of the pool.
 * The rest of the transaction keeps both limits on the side of Postgres; the connection does not.
 * Returns how many rows it changed.
 */
export async function changeMany(
  client: PoolClient,
  text: string,
  values: unknown[],
): Promise<number> {
  await client.query(
    `SELECT set_config('statement_timeout', $1, true), set_config('lock_timeout', $2, true)`,
    [String(MANY_MS), String(STATEMENT_TIMEOUT_MS)],
  );
  const { rowCount } = await client.query(limited(text, MANY_MS + REPLY_MS, values));
  return rowCount ?? 0;
}

/** Makes the pool injectable everywhere and ends it once the app has stopped serving. */
@Global()
@Module({})
export class DbModule implements OnApplicationShutdown {
  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  static forRoot(pool: Pool): DynamicModule {
    return {
      module: DbModule,
      providers: [{ provide: PG_POOL, useValue: pool }],
      exports: [PG_POOL],
    };
  }

  async onApplicationShutdown(): Promise<void> {
    await this.pool.end();
  }
}
