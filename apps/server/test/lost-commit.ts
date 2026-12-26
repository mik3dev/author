import type { Pool, PoolClient } from 'pg';
import { vi } from 'vitest';

/**
 * The next connection of the pool commits in the database, and then loses the reply: what `pg`
 * reports when the connection drops at that moment.
 */
export function loseNextCommitReply(pool: Pool): void {
  const connect = pool.connect.bind(pool) as () => Promise<PoolClient>;
  vi.spyOn(pool, 'connect').mockImplementationOnce((async () => {
    const client = await connect();
    const query = client.query.bind(client) as (...args: unknown[]) => Promise<unknown>;
    client.query = (async (...args: unknown[]) => {
      const result = await query(...args);
      if (args[0] === 'COMMIT') throw new Error('reply to COMMIT lost');
      return result;
    }) as never;
    return client;
  }) as never);
}
