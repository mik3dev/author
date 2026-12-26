import { setTimeout } from 'node:timers/promises';
import type { Pool, PoolClient } from 'pg';
import { vi } from 'vitest';
import type { SsoService } from '../src/sso/sso.service.js';

// Less than the time limit of a test, so that this error shows and not that one.
const LIMIT_MS = 3000;

/** Waits until somebody waits for a lock that `holder` has. Returns the backends that do. */
export async function untilBlockedBy(pool: Pool, holder: PoolClient): Promise<number[]> {
  const { rows } = await holder.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
  const deadline = Date.now() + LIMIT_MS;
  while (Date.now() < deadline) {
    // Not on `holder`: inside a transaction, this view does not change.
    const blocked = await pool.query<{ pid: number }>(
      'SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))',
      [rows[0]!.pid],
    );
    if (blocked.rows.length > 0) return blocked.rows.map(({ pid }) => pid);
    await setTimeout(10);
  }
  throw new Error(`nobody waited for the lock within ${LIMIT_MS} ms`);
}

/**
 * A login of the user in the browser of `previous`. Returns when it has written over the row of that
 * session; `done` when somebody waited for the row, and the login committed.
 */
export async function loginUntilWaitedFor(
  sso: SsoService,
  pool: Pool,
  { userId, previous }: { userId: string; previous: string },
): Promise<{ done: ReturnType<SsoService['start']> }> {
  const inner = sso as unknown as {
    insert(client: PoolClient, ...rest: unknown[]): Promise<void>;
  };
  const insert = inner.insert.bind(sso);
  const written = Promise.withResolvers<void>();
  vi.spyOn(inner, 'insert').mockImplementationOnce(async (client, ...rest) => {
    await insert(client, ...rest);
    written.resolve();
    await untilBlockedBy(pool, client);
  });
  const done = sso.start(userId, { passwordHash: 'hash', previous });
  await Promise.race([written.promise, done]);
  return { done };
}
