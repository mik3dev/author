import { randomBytes } from 'node:crypto';
import { createEnvelope, generateKek } from '@mik3dev/auth-envelope';
import type { Pool } from 'pg';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { usePgTestDb } from '../../test/test-db.js';
import { createPool } from '../db/pool.js';
import { DbKeyStore } from './db-key-store.js';
import { openOrCreateSecret } from './sealed-secrets.js';

const db = usePgTestDb();

const WRONG_KEK = 'the KEK does not open the keys stored in the database';
const envelopeWith = (key: string) =>
  createEnvelope({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] });
const envelope = envelopeWith(generateKek('aes-kw').key);
const otherEnvelope = envelopeWith(generateKek('aes-kw').key);
const newSecret = () => randomBytes(32);

describe('openOrCreateSecret', () => {
  let pool: Pool;
  beforeEach(async () => {
    pool = await db.freshPool();
  });

  const rows = async () => (await pool.query('SELECT * FROM sealed_secrets ORDER BY name')).rows;

  it('creates the secret once, sealed for its name, and opens the same one afterwards', async () => {
    const created = await openOrCreateSecret(pool, envelope, 'pepper', newSecret);
    expect(created).toHaveLength(32);
    const create = vi.fn(newSecret);
    expect(await openOrCreateSecret(pool, envelope, 'pepper', create)).toEqual(created);
    expect(create).not.toHaveBeenCalled();

    const [row] = await rows();
    expect(await envelope.open(row.sealed, 'secret:pepper')).toEqual(created);
    for (const encoding of ['hex', 'base64', 'base64url'] as const) {
      expect(row.sealed).not.toContain(created.toString(encoding));
    }
  });

  it('gives every name its own secret', async () => {
    const one = await openOrCreateSecret(pool, envelope, 'one', newSecret);
    expect(await openOrCreateSecret(pool, envelope, 'two', newSecret)).not.toEqual(one);
  });

  it('creates one secret when two servers start together', async () => {
    const [a, b] = await Promise.all([
      openOrCreateSecret(pool, envelope, 'pepper', newSecret),
      openOrCreateSecret(pool, envelope, 'pepper', newSecret),
    ]);
    expect(a).toEqual(b);
    expect(await rows()).toHaveLength(1);
  });

  it('fails with a clear message and changes nothing when the KEK is wrong', async () => {
    await openOrCreateSecret(pool, envelope, 'pepper', newSecret);
    const before = await rows();
    await expect(openOrCreateSecret(pool, otherEnvelope, 'pepper', newSecret)).rejects.toThrow(
      WRONG_KEK,
    );
    expect(await rows()).toEqual(before);
  });

  it('seals nothing new with a KEK that does not open what is already there', async () => {
    await DbKeyStore.open(pool, envelope, { retireAfterMs: { access: 1, id: 1 } });
    await expect(openOrCreateSecret(pool, otherEnvelope, 'pepper', newSecret)).rejects.toThrow(
      WRONG_KEK,
    );
    expect(await rows()).toEqual([]);
  });

  it('does not take a database failure for a wrong KEK', async () => {
    const url = new URL(await db.freshUrl()); // not migrated: no tables
    const empty = createPool(url.href);
    await expect(openOrCreateSecret(empty, envelope, 'pepper', newSecret)).rejects.toMatchObject({
      code: '42P01',
    });
    await empty.end();
  });
});
