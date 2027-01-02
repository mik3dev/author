import { generateKeyPair } from 'node:crypto';
import { setTimeout } from 'node:timers/promises';
import { promisify } from 'node:util';
import {
  importKey,
  KeyError,
  type KeyStatus,
  type KeyStore,
  type ManagedKey,
  type PublicJwk,
  type SigningAlgorithm,
} from '@mik3dev/auth-crypto';
import type { Envelope } from '@mik3dev/auth-envelope';
import { Logger } from '@nestjs/common';
import type { Pool } from 'pg';
import type { Actor, StoredEvent } from '../audit/audit-event.js';
import { insertEvent, logStored } from '../audit/record.js';
import type { Querier } from '../db/pool.js';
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
const ALGORITHMS = { access: 'Ed25519', id: 'RS256' } as const satisfies Record<
  KeyLine,
  SigningAlgorithm
>;
const RSA_BITS = 3072;
// Who reads the keys again keeps signatures waiting: it gives up sooner than a rotation does.
const RELOAD_LIMITS = { lockMs: 5000 };
// Clients give up on the JWKS after 5 s (jose, the library's `RemoteJwks`): it waits less than that.
const PUBLISH_WAIT_MS = 1000;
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

type Rotation = Readonly<{
  /** As it was stored, with the address of the request that rotated: its line may come from another. */
  event: StoredEvent;
  /** The next access key that it made: the database has it only if the rotation happened. */
  madeKid: string;
}>;

/** Writes the event of the rotation that made `keys`. */
async function recordRotation(
  client: Querier,
  keys: readonly LoadedKey[],
  actor: Actor,
): Promise<Rotation> {
  const kid = (line: KeyLine, status: KeyStatus): string =>
    keys.find(k => k.line === line && k.key.status === status)!.key.kid; // loadKeys checked them
  // What signs from it on.
  const details = { accessKid: kid('access', 'active'), idKid: kid('id', 'active') };
  const event = await insertEvent(client, { ...actor, action: 'keys.rotated', details });
  return { event, madeKid: kid('access', 'next') };
}

/** Every rotation that happened is logged once, here; `unconfirmed` when it was noticed late. */
function logRotation({ event }: Rotation, late?: 'unconfirmed'): void {
  logStored(event, late && { unconfirmed: true });
}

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
  client: Querier,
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
    // As bytes: a string could not be zeroed.
    return await importKey({ privateKey: opened, alg, status });
  } finally {
    opened.fill(0);
  }
}

/** Every key, in the order a key store publishes them: the access line first. */
async function loadKeys(client: Querier, envelope: Envelope): Promise<readonly LoadedKey[]> {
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

async function createFirstKeys(client: Querier, envelope: Envelope, now: number): Promise<void> {
  const { rowCount } = await client.query('SELECT 1 FROM signing_keys LIMIT 1');
  if (rowCount) return;
  await assertKekOpensStored(client, envelope);
  await insertKeys(client, envelope, 'active', now);
  await insertKeys(client, envelope, 'next', now);
}

/** Rotates, unless the latest activation is too recent: then nothing changes, and returns it. */
async function rotateRows(
  client: Querier,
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
 * Known limit: the keys are read when the store opens and on its own rotate(), never in between.
 * A second server would keep signing with the key it loaded, which the others accept only for
 * `retireAfterMs` after they rotate it out. One server is the supported setup; for more, reload
 * on a timer or on LISTEN / NOTIFY.
 */
export class DbKeyStore {
  /**
   * Both lines, for the library: signs access tokens (Ed25519) unless it is asked for the RS256 of
   * ID tokens. `verifyForKnownAudience` tells the lines apart by algorithm and `typ`; the guards of
   * the library, by `typ` alone.
   */
  readonly keyStore: KeyStore = {
    getActiveSigningKey: async (alg = ALGORITHMS.access) => {
      const line = LINES.find(name => ALGORITHMS[name] === alg);
      if (line === undefined) throw new KeyError('no signing key for the requested algorithm');
      return this.activeKey(line);
    },
    getVerificationKeys: async () => (await this.published()).map(({ key }) => key),
  };

  /**
   * Set when COMMIT was sent for a rotation and no reply said how it went, until the database has
   * been read again.
   */
  private doubt?: Rotation;
  /** The one reading of the database that everybody waits for. */
  private reading?: Promise<void>;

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
   * RotationClockError when that rotation is dated after now. Leaves the event `keys.rotated` of
   * `actor`, in the same transaction.
   */
  async rotate(actor: Actor): Promise<void> {
    let sent: Rotation | undefined;
    const { last, now, keys } = await withKeyLock(this.pool, async client => {
      // A rotation in doubt is settled first: this one would hide it.
      if (this.doubt !== undefined) this.adopt(await loadKeys(client, this.envelope));
      // Read under the lock: after waiting for it, a time from before could precede the last rotation.
      const now = this.now();
      const last = await rotateRows(client, this.envelope, this.retireAfterMs, now);
      // Before the commit: if the new keys cannot be loaded, nothing changes.
      const keys = await loadKeys(client, this.envelope);
      const rotation = last === undefined ? await recordRotation(client, keys, actor) : undefined;
      // Nothing is left but COMMIT: only from here on can the outcome be unknown.
      sent = rotation;
      return { last, now, keys };
    }).catch(async (error: unknown) => {
      if (sent !== undefined) {
        this.doubt = sent;
        // `reload` logs its own failure; the rotation's is the one to report.
        await this.reload().catch(() => undefined);
      }
      throw error;
    });
    // Also when it was refused: another server may be the one that rotated.
    this.adopt(keys);
    if (last !== undefined) throw refusal(last, now);
    logRotation(sent!);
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

  /**
   * Reads the database again while a rotation is in doubt. Nothing is signed until then: after a
   * lost reply with the database still unreadable, signing is refused until it can be read.
   */
  private async reload(): Promise<void> {
    while (this.doubt !== undefined) await (this.reading ??= this.read(this.doubt));
  }

  /** Under the lock, so that an unfinished COMMIT is waited for. */
  private read(doubt: Rotation): Promise<void> {
    return withKeyLock(this.pool, client => loadKeys(client, this.envelope), RELOAD_LIMITS)
      .then(keys => {
        // Another rotation may have settled it, or raised a new doubt, meanwhile.
        if (this.doubt === doubt) this.adopt(keys);
      })
      .catch((error: unknown) => {
        if (this.doubt !== doubt) return;
        logger.warn('the signing keys could not be read again');
        throw error;
      })
      .finally(() => {
        this.reading = undefined;
      });
  }

  /** Takes keys that were just read, and settles the rotation in doubt, if there is one. */
  private adopt(keys: readonly LoadedKey[]): void {
    const doubt = this.doubt;
    this.keys = keys;
    this.doubt = undefined;
    if (doubt !== undefined && keys.some(({ key }) => key.kid === doubt.madeKid)) {
      logRotation(doubt, 'unconfirmed');
    }
  }

  /**
   * The keys to publish and to verify with. Read again while a rotation is in doubt, so that a new
   * `next` is known before it signs; the loaded ones while that fails, and `read` logs it, or takes
   * long: the reading then goes on for later calls.
   */
  private async published(): Promise<readonly LoadedKey[]> {
    const waited = new AbortController();
    const reading = this.reload().catch(() => undefined);
    // Aborted to clear the timer, which rejects it: nothing to report.
    const limit = setTimeout(PUBLISH_WAIT_MS, undefined, { signal: waited.signal });
    await Promise.race([reading, limit.catch(() => undefined)]);
    waited.abort();
    return this.current();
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
