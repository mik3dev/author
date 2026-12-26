import { generateKeyPair } from 'node:crypto';
import { promisify } from 'node:util';
import {
  importKey,
  type KeyStatus,
  type KeyStore,
  type ManagedKey,
  type PublicJwk,
} from '@mik3dev/auth-crypto';
import type { Envelope } from '@mik3dev/auth-envelope';
import { Logger } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { logEvent } from '../events.js';
import {
  assertKekOpensStored,
  openSealed,
  signingKeyContext,
  withKeyLock,
} from './sealed-secrets.js';

export type KeyLine = 'access' | 'id';

export interface KeySummary {
  kid: string;
  line: KeyLine;
  alg: string;
  status: KeyStatus;
  createdAtMs: number;
  retiredAtMs: number | null;
  /** When a retiring key stops verifying; null for the others. */
  verifiesUntilMs: number | null;
}

export interface DbKeyStoreOptions {
  /** How long a retired key of each line still verifies: at least the lifetime of its tokens. */
  retireAfterMs: Record<KeyLine, number>;
  now?: () => number;
}

/** Another rotation happened less than 15 minutes ago. */
export class RotationTooSoonError extends Error {
  constructor(
    readonly retryAtMs: number,
    readonly retryAfterSec: number,
  ) {
    super('the signing keys were rotated less than 15 minutes ago');
    this.name = 'RotationTooSoonError';
  }
}

/**
 * The last rotation is dated after now: a clock was ahead then, or is behind now. Nothing rotates
 * until `retryAtMs` by this server's clock.
 */
export class RotationClockError extends Error {
  constructor(
    readonly lastRotationMs: number,
    readonly retryAtMs: number,
  ) {
    super('the last rotation is dated after the clock of this server');
    this.name = 'RotationClockError';
  }
}

const logger = new Logger('Keys');

const LINES = ['access', 'id'] as const satisfies KeyLine[];
const ALGORITHMS = { access: 'Ed25519', id: 'RS256' } as const satisfies Record<KeyLine, string>;
const RSA_BITS = 3072;
// Longer than clients cache the JWKS, so they know a key before it signs.
const MIN_ROTATION_INTERVAL_MS = 15 * 60_000;

type KeyRow = {
  kid: string;
  line: KeyLine;
  status: KeyStatus;
  sealed_private: string | null;
  public_jwk: PublicJwk;
  created_at_ms: number;
  retired_at_ms: number | null;
};
type LoadedKey = Readonly<{
  line: KeyLine;
  key: ManagedKey;
  createdAtMs: number;
  retiredAtMs: number | null;
}>;

const generateKeys = promisify(generateKeyPair);

async function generatePem(line: KeyLine): Promise<string> {
  const { privateKey } =
    line === 'access'
      ? await generateKeys('ed25519')
      : await generateKeys('rsa', { modulusLength: RSA_BITS });
  return privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
}

/** Generates and stores one key per line. */
async function insertKeys(
  client: PoolClient,
  envelope: Envelope,
  status: 'active' | 'next',
  now: number,
): Promise<void> {
  const created = await Promise.all(
    LINES.map(async line => {
      const privateKey = await generatePem(line);
      const { kid, alg, publicJwk } = await importKey({ privateKey, alg: ALGORITHMS[line] });
      const sealed = await envelope.seal(privateKey, signingKeyContext(kid));
      return [kid, line, alg, status, sealed, publicJwk, now];
    }),
  );
  for (const values of created) {
    await client.query(
      `INSERT INTO signing_keys (kid, line, alg, status, sealed_private, public_jwk, created_at_ms)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      values,
    );
  }
}

async function importRow(envelope: Envelope, row: KeyRow): Promise<ManagedKey> {
  const { status } = row;
  const alg = ALGORITHMS[row.line];
  if (row.sealed_private === null) {
    return importKey({ publicKey: JSON.stringify(row.public_jwk), alg, status });
  }
  const opened = await openSealed(envelope, row.sealed_private, signingKeyContext(row.kid));
  try {
    // importKey only takes strings, which cannot be zeroed: only the opened bytes are.
    return await importKey({ privateKey: opened.toString('utf8'), alg, status });
  } finally {
    opened.fill(0);
  }
}

/** Every key, in the order a key store publishes them: the access line first. */
async function loadKeys(client: PoolClient, envelope: Envelope): Promise<readonly LoadedKey[]> {
  const { rows } = await client.query<KeyRow>(
    `SELECT kid, line, status, sealed_private, public_jwk, created_at_ms, retired_at_ms
       FROM signing_keys
      ORDER BY line, array_position(ARRAY['active', 'next', 'retiring'], status), retired_at_ms DESC`,
  );
  const keys = await Promise.all(
    rows.map(async row => ({
      line: row.line,
      key: Object.freeze(await importRow(envelope, row)),
      createdAtMs: row.created_at_ms,
      retiredAtMs: row.retired_at_ms,
    })),
  );
  for (const line of LINES) {
    for (const status of ['active', 'next']) {
      const usable = keys.some(k => k.line === line && k.key.status === status && k.key.privateKey);
      if (!usable) throw new Error(`the database has no ${status} ${line} signing key`);
    }
  }
  return keys;
}

async function createFirstKeys(client: PoolClient, envelope: Envelope, now: number): Promise<void> {
  const { rowCount } = await client.query('SELECT 1 FROM signing_keys LIMIT 1');
  if (rowCount) return;
  await assertKekOpensStored(client, envelope);
  await insertKeys(client, envelope, 'active', now);
  await insertKeys(client, envelope, 'next', now);
}

/** Rotates, unless the latest activation is too recent: then nothing changes, and returns it. */
async function rotateRows(
  client: PoolClient,
  envelope: Envelope,
  retireAfterMs: Record<KeyLine, number>,
  now: number,
): Promise<number | undefined> {
  // A key is activated when the previous one retires, so a new installation can rotate at once.
  const { rows } = await client.query<{ last: number | null }>(
    'SELECT max(retired_at_ms) AS last FROM signing_keys',
  );
  const last = rows[0]?.last ?? null;
  if (last !== null && now - last < MIN_ROTATION_INTERVAL_MS) return last;

  await client.query(
    `UPDATE signing_keys SET status = 'retiring', sealed_private = NULL, retired_at_ms = $1
      WHERE status = 'active'`,
    [now],
  );
  await client.query(`UPDATE signing_keys SET status = 'active' WHERE status = 'next'`);
  await insertKeys(client, envelope, 'next', now);
  for (const line of LINES) {
    await client.query('DELETE FROM signing_keys WHERE line = $1 AND retired_at_ms <= $2', [
      line,
      now - retireAfterMs[line],
    ]);
  }
  return undefined;
}

function refusal(lastMs: number, now: number): RotationTooSoonError | RotationClockError {
  const retryAtMs = lastMs + MIN_ROTATION_INTERVAL_MS;
  if (lastMs > now) return new RotationClockError(lastMs, retryAtMs);
  return new RotationTooSoonError(retryAtMs, Math.ceil((retryAtMs - now) / 1000));
}

/**
 * Two lines of signing keys, sealed in `signing_keys`, which is the source of truth.
 *
 * ponytail: the keys are read when the store opens and on its own rotate(), never in between.
 * A second server would keep signing with the key it loaded, which the others accept only for
 * `retireAfterMs` after they rotate it out. One server is the supported setup; for more, reload
 * on a timer or on LISTEN / NOTIFY.
 */
export class DbKeyStore {
  // GAP(G5): a library key store has one active key for everything, so the store given to the
  // library signs with Ed25519 and also publishes the RS256 line, and a second one signs with it.
  /** Signs access tokens (Ed25519) and publishes both lines. */
  readonly access: KeyStore = {
    getActiveSigningKey: () => this.activeKey('access'),
    getVerificationKeys: async () => this.current().map(({ key }) => key),
  };
  /** Signs ID tokens (RS256) and knows only its own line. */
  readonly id: KeyStore = {
    getActiveSigningKey: () => this.activeKey('id'),
    getVerificationKeys: async () =>
      this.current()
        .filter(({ line }) => line === 'id')
        .map(({ key }) => key),
  };

  /** True after a failed rotation, until the database has been read again. */
  private stale = false;

  private constructor(
    private readonly pool: Pool,
    private readonly envelope: Envelope,
    private readonly retireAfterMs: Record<KeyLine, number>,
    private readonly now: () => number,
    private keys: readonly LoadedKey[],
  ) {}

  /** Opens the stored keys, creating them on the first start. */
  static async open(
    pool: Pool,
    envelope: Envelope,
    { retireAfterMs, now = Date.now }: DbKeyStoreOptions,
  ): Promise<DbKeyStore> {
    const keys = await withKeyLock(pool, async client => {
      await createFirstKeys(client, envelope, now());
      return loadKeys(client, envelope);
    });
    return new DbKeyStore(pool, envelope, retireAfterMs, now, keys);
  }

  /**
   * Promotes `next` in both lines and keeps the old keys for verification only.
   * Within 15 minutes of the previous rotation, by any server, throws RotationTooSoonError, or
   * RotationClockError when that rotation is dated after now.
   */
  async rotate(): Promise<void> {
    const now = this.now();
    const { last, keys } = await withKeyLock(this.pool, async client => {
      const last = await rotateRows(client, this.envelope, this.retireAfterMs, now);
      // Before the commit: if the new keys cannot be loaded, nothing changes.
      return { last, keys: await loadKeys(client, this.envelope) };
    }).catch(async (error: unknown) => {
      // The reply to COMMIT may be what was lost, and the database has rotated: nothing is signed
      // from here on without reading it again.
      this.stale = true;
      await this.reload().catch(() => logger.warn('the signing keys could not be read again'));
      throw error;
    });
    // Also when it was refused: another server may be the one that rotated.
    this.keys = keys;
    this.stale = false;
    if (last !== undefined) throw refusal(last, now);
  }

  async list(): Promise<KeySummary[]> {
    await this.reload();
    return this.current().map(({ line, key, createdAtMs, retiredAtMs }) => ({
      kid: key.kid,
      line,
      alg: key.alg,
      status: key.status,
      createdAtMs,
      retiredAtMs,
      verifiesUntilMs: retiredAtMs === null ? null : retiredAtMs + this.retireAfterMs[line],
    }));
  }

  /** The loaded keys without the ones whose retirement has ended. */
  private current(): readonly LoadedKey[] {
    const now = this.now();
    return this.keys.filter(
      ({ line, retiredAtMs }) =>
        retiredAtMs === null || now < retiredAtMs + this.retireAfterMs[line],
    );
  }

  /** Reads the database again if it has to. Under the lock: an unfinished COMMIT is waited for. */
  private async reload(): Promise<void> {
    if (!this.stale) return;
    const keys = await withKeyLock(this.pool, client => loadKeys(client, this.envelope));
    if (!this.stale) return; // another call read them meanwhile
    const before = this.loadedActive('access').kid;
    this.keys = keys;
    this.stale = false;
    const [accessKid, idKid] = LINES.map(line => this.loadedActive(line).kid);
    // The rotation that was reported as failed did happen: the logs must say so.
    if (accessKid !== before) {
      logEvent('keys.rotated', { accessKid: accessKid!, idKid: idKid!, unconfirmed: true });
    }
  }

  private async activeKey(line: KeyLine): Promise<ManagedKey> {
    await this.reload();
    return this.loadedActive(line);
  }

  private loadedActive(line: KeyLine): ManagedKey {
    const active = this.keys.find(k => k.line === line && k.key.status === 'active');
    if (!active) throw new Error(`no active ${line} signing key`); // loadKeys rules it out
    return active.key;
  }
}
