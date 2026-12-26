import type { Pool, PoolClient } from 'pg';
import { vi } from 'vitest';

type Query = (...args: unknown[]) => Promise<unknown>;
type Lose = (client: PoolClient, query: Query, args: unknown[]) => Promise<unknown>;

const textOf = (query: unknown): unknown =>
  typeof query === 'string' ? query : (query as { text?: unknown }).text;

/** `lose` stands for that query of the next connection of the pool. */
function onNext(pool: Pool, text: string, lose: Lose): void {
  const connect = pool.connect.bind(pool) as () => Promise<PoolClient>;
  // As a word: `BEGIN ISOLATION LEVEL READ COMMITTED` is no COMMIT.
  const word = new RegExp(`\\b${text}\\b`);
  vi.spyOn(pool, 'connect').mockImplementationOnce((async () => {
    const client = await connect();
    const query = client.query.bind(client) as Query;
    client.query = ((...args: unknown[]) =>
      word.test(String(textOf(args[0]))) ? lose(client, query, args) : query(...args)) as never;
    return client;
  }) as never);
}

/**
 * The next connection of the pool commits in the database, and then loses the reply: what `pg`
 * reports when the connection drops at that moment.
 */
export function loseNextCommitReply(pool: Pool): void {
  onNext(pool, 'COMMIT', async (_client, query, args) => {
    await query(...args);
    throw new Error('reply to COMMIT lost');
  });
}

/**
 * Like a connection dropped without a word, at the query that holds `text`: the server gets it and
 * does it, and no reply ever arrives.
 */
export function silenceNextReply(pool: Pool, text: string): void {
  onNext(pool, text, (client, query, args) => {
    const reply = query(...args);
    // Stops reading what the server sends to this connection.
    (client as unknown as { connection: { stream: { pause(): void } } }).connection.stream.pause();
    return reply;
  });
}

/** The connection drops before the COMMIT reaches the database: nothing is done. */
export function failNextCommit(pool: Pool): void {
  onNext(pool, 'COMMIT', () => Promise.reject(new Error('COMMIT was not received')));
}
