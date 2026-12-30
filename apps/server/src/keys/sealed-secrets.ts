import { type Envelope, EnvelopeError } from '@mik3dev/auth-envelope';
import type { Pool, PoolClient, QueryResult, QueryResultRow } from 'pg';
import { limited, REPLY_MS } from '../db/pool.js';

export const signingKeyContext = (kid: string): string => `signing-key:${kid}`;
const secretContext = (name: string): string => `secret:${name}`;

// The idle limit is longer than generating the keys (RSA 3072) takes: the transaction waits for
// that. No query here runs long: Postgres ends one after `queryMs`, and a reply that takes longer is
// not coming. A connection dropped without a word reports nothing by itself.
const LOCK_LIMITS = { lockMs: 30_000, idleMs: 60_000, queryMs: 5000 };

/** The queries of one transaction of `withKeyLock`, each with a time limit. */
export interface KeyClient {
  query<R extends QueryResultRow = QueryResultRow>(
    text: string,
    values?: unknown[],
  ): Promise<QueryResult<R>>;
}

const limitedClient = (client: PoolClient, limitMs: number): KeyClient => ({
  query: <R extends QueryResultRow>(text: string, values?: unknown[]) =>
    client.query<R>(limited(text, limitMs, values)),
});

/**
 * Runs `task` in a transaction, one at a time across every server on this database: what is
 * created or rotated depends on what is already stored. A process that stops in the middle does
 * not keep the lock: Postgres ends its transaction after `idleMs`, and nobody waits past `lockMs`.
 * No reply soon after `queryMs` is an error, to COMMIT too: then its outcome is unknown.
 */
export async function withKeyLock<T>(
  pool: Pool,
  task: (client: KeyClient) => Promise<T>,
  limits: Partial<typeof LOCK_LIMITS> = {},
): Promise<T> {
  const { lockMs, idleMs, queryMs } = { ...LOCK_LIMITS, ...limits };
  const client = await pool.connect();
  // The pool listens to idle clients only: without a listener, a connection lost between two
  // queries would end the process. The next query fails and reports it.
  const onError = (): void => undefined;
  client.on('error', onError);
  const queries = limitedClient(client, queryMs + REPLY_MS);
  let committed = false;
  try {
    // Whatever the database defaults to: a snapshot older than the lock would miss what the one
    // before committed.
    await queries.query('BEGIN ISOLATION LEVEL READ COMMITTED');
    // Local to the transaction: the pool's connections keep their settings. The limit of a statement
    // is longer than the one of the lock, so that the error says that it was the lock.
    const waitMs = lockMs + REPLY_MS;
    await queries.query(
      `SELECT set_config('lock_timeout', $1, true),
              set_config('idle_in_transaction_session_timeout', $2, true),
              set_config('statement_timeout', $3, true)`,
      [String(lockMs), String(idleMs), String(waitMs)],
    );
    // Keyed by the table, so installations in different schemas do not wait for each other. The
    // shorter limit counts from the next statement on.
    await limitedClient(client, waitMs + REPLY_MS).query(
      `SELECT pg_advisory_xact_lock('signing_keys'::regclass::oid::bigint),
              set_config('statement_timeout', $1, true)`,
      [String(queryMs)],
    );
    const result = await task(queries);
    await queries.query('COMMIT');
    committed = true;
    return result;
  } finally {
    client.off('error', onError);
    // Closing the connection (not returning it to the pool) rolls a failed transaction back.
    client.release(!committed);
  }
}

/** Opens a stored value. The caller zeroes the result. */
export async function openSealed(
  envelope: Envelope,
  sealed: string,
  context: string,
): Promise<Buffer> {
  try {
    return await envelope.open(sealed, context);
  } catch (error) {
    if (!(error instanceof EnvelopeError)) throw error;
    throw new Error('the KEK does not open the keys stored in the database', { cause: error });
  }
}

/**
 * Call before sealing the first value of a kind: with a wrong KEK it would be stored next to
 * values sealed with the right one, and then no KEK opens the whole database.
 */
export async function assertKekOpensStored(client: KeyClient, envelope: Envelope): Promise<void> {
  const keys = await client.query<{ kid: string; sealed: string }>(
    'SELECT kid, sealed_private AS sealed FROM signing_keys WHERE sealed_private IS NOT NULL',
  );
  const secrets = await client.query<{ name: string; sealed: string }>(
    'SELECT name, sealed FROM sealed_secrets',
  );
  const stored = [
    ...keys.rows.map(({ kid, sealed }) => ({ sealed, context: signingKeyContext(kid) })),
    ...secrets.rows.map(({ name, sealed }) => ({ sealed, context: secretContext(name) })),
  ];
  for (const { sealed, context } of stored) {
    (await openSealed(envelope, sealed, context)).fill(0);
  }
}

/** The secret stored under `name`, created on first use. The caller zeroes the result. */
export function openOrCreateSecret(
  pool: Pool,
  envelope: Envelope,
  name: string,
  create: () => Buffer,
): Promise<Buffer> {
  return withKeyLock(pool, async client => {
    const { rows } = await client.query<{ sealed: string }>(
      'SELECT sealed FROM sealed_secrets WHERE name = $1',
      [name],
    );
    if (rows[0]) return openSealed(envelope, rows[0].sealed, secretContext(name));
    await assertKekOpensStored(client, envelope);
    const secret = create();
    await client.query('INSERT INTO sealed_secrets (name, sealed) VALUES ($1, $2)', [
      name,
      await envelope.seal(secret, secretContext(name)),
    ]);
    return secret;
  });
}
