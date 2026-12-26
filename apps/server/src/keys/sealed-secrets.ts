import { type Envelope, EnvelopeError } from '@mik3dev/auth-envelope';
import type { Pool, PoolClient } from 'pg';

export const signingKeyContext = (kid: string): string => `signing-key:${kid}`;
const secretContext = (name: string): string => `secret:${name}`;

// The idle limit is longer than generating the keys (RSA 3072) takes: the transaction waits for that.
export const LOCK_LIMITS = { lockMs: 30_000, idleMs: 60_000 };

/**
 * Runs `task` in a transaction, one at a time across every server on this database: what is
 * created or rotated depends on what is already stored. A process that stops in the middle does
 * not keep the lock: Postgres ends its transaction after `idleMs`, and nobody waits past `lockMs`.
 */
export async function withKeyLock<T>(
  pool: Pool,
  task: (client: PoolClient) => Promise<T>,
  { lockMs, idleMs } = LOCK_LIMITS,
): Promise<T> {
  const client = await pool.connect();
  // The pool listens to idle clients only: without a listener, a connection lost between two
  // queries would end the process. The next query fails and reports it.
  const onError = (): void => undefined;
  client.on('error', onError);
  let committed = false;
  try {
    await client.query('BEGIN');
    // Local to the transaction: the pool's connections keep their settings.
    await client.query(
      `SELECT set_config('lock_timeout', $1, true),
              set_config('idle_in_transaction_session_timeout', $2, true)`,
      [String(lockMs), String(idleMs)],
    );
    // Keyed by the table, so installations in different schemas do not wait for each other.
    await client.query(`SELECT pg_advisory_xact_lock('signing_keys'::regclass::oid::bigint)`);
    const result = await task(client);
    await client.query('COMMIT');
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
export async function assertKekOpensStored(client: PoolClient, envelope: Envelope): Promise<void> {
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
