import { createEnvelope, type Envelope, generateKek } from '@mik3dev/auth-envelope';
import type { Pool } from 'pg';
import type { Actor } from '../src/audit/audit-event.js';
import { DbKeyStore } from '../src/keys/db-key-store.js';
import { usePgTestDb } from './test-db.js';

// At import time, like the harness.
export const db = usePgTestDb();

export const MINUTE = 60_000;
export const RETIRE_AFTER_MS = { access: 10 * MINUTE, id: 725 * MINUTE };
export const START = 1_800_000_000_000;
/** Who asks for the rotations. */
export const ADMIN: Actor = {
  actorId: '00000000-0000-4000-8000-0000000000a1',
  sid: '00000000-0000-4000-8000-0000000000b1',
};

export const envelopeWith = (key: string): Envelope =>
  createEnvelope({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] });
export const envelope = envelopeWith(generateKek('aes-kw').key);

/** A database, a clock and stores of its own for each test. */
export async function setup() {
  const url = await db.freshUrl();
  const pool = await db.freshPool(url);
  const clock = { now: START };
  return {
    url,
    pool,
    clock,
    open: (over: { pool?: Pool; envelope?: Envelope } = {}) =>
      DbKeyStore.open(over.pool ?? pool, over.envelope ?? envelope, {
        retireAfterMs: RETIRE_AFTER_MS,
        now: () => clock.now,
      }),
    rows: async () => (await pool.query('SELECT * FROM signing_keys ORDER BY kid')).rows,
  };
}
