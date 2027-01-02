import { randomBytes } from 'node:crypto';
import { importKey, KeyError, type KeyStore, type SigningAlgorithm } from '@mik3dev/auth-crypto';
import { generateKek } from '@mik3dev/auth-envelope';
import { Logger } from '@nestjs/common';
import { describe, expect, it } from 'vitest';
import {
  ADMIN,
  db,
  envelope,
  envelopeWith,
  MINUTE,
  RETIRE_AFTER_MS,
  setup,
  START,
} from '../../test/keys.js';
import { untilBlockedBy } from '../../test/locks.js';
import { createPool } from '../db/pool.js';
import {
  DbKeyStore,
  type KeyLine,
  RotationClockError,
  RotationTooSoonError,
} from './db-key-store.js';
import { openOrCreateSecret } from './sealed-secrets.js';

// Each rotation logs a line. Not with a spy: the tests run at the same time, and would share it.
Logger.overrideLogger(false);

const WRONG_KEK = 'the KEK does not open the keys stored in the database';
const otherEnvelope = envelopeWith(generateKek('aes-kw').key);

// Concurrent: most of the time goes into generating RSA keys.
describe.concurrent('DbKeyStore', () => {
  const activeKid = async (store: KeyStore, alg?: SigningAlgorithm) =>
    (await store.getActiveSigningKey(alg)).kid;
  const verificationKids = async (store: KeyStore, alg?: SigningAlgorithm) =>
    (await store.getVerificationKeys())
      .filter(key => alg === undefined || key.alg === alg)
      .map(key => key.kid);
  /** Active, next and retiring kids of a line, in the published order. */
  const kids = async (store: DbKeyStore, line: KeyLine) =>
    (await store.list()).filter(key => key.line === line).map(key => key.kid);

  describe('first start', () => {
    it('creates both lines once and reopens the same keys', async () => {
      const { open, rows } = await setup();
      const a = await open();
      const b = await open();
      expect((await a.list()).map(k => `${k.line}:${k.alg}:${k.status}`).sort()).toEqual([
        'access:Ed25519:active',
        'access:Ed25519:next',
        'id:RS256:active',
        'id:RS256:next',
      ]);
      expect(await activeKid(b.keyStore)).toBe(await activeKid(a.keyStore));
      expect(await b.list()).toEqual(await a.list());
      expect(await rows()).toHaveLength(4);
    });

    it('creates one set of keys when two servers start together', async () => {
      const { open, rows, url } = await setup();
      const [a, b] = await Promise.all([open(), open({ pool: await db.freshPool(url) })]);
      expect(await a.list()).toEqual(await b.list());
      expect(await rows()).toHaveLength(4);
    });

    it('signs with one line per algorithm: 3072-bit RSA for ID tokens', async () => {
      const { open } = await setup();
      const store = await open();
      const access = await store.keyStore.getActiveSigningKey();
      const id = await store.keyStore.getActiveSigningKey('RS256');
      expect([access.alg, id.alg]).toEqual(['Ed25519', 'RS256']);
      expect(await activeKid(store.keyStore, 'Ed25519')).toBe(access.kid);
      expect([access.privateKey?.type, id.privateKey?.type]).toEqual(['private', 'private']);
      expect(id.publicKey.asymmetricKeyDetails?.modulusLength).toBe(3072);
      expect(id.warnings).toEqual([]);
    });

    it('refuses to sign with an algorithm that it does not have', async () => {
      const { open } = await setup();
      const { keyStore } = await open();
      for (const alg of ['ES256', 'PS256', '', 'toString'] as SigningAlgorithm[]) {
        await expect(keyStore.getActiveSigningKey(alg), alg).rejects.toThrow(KeyError);
      }
    });

    it('names every key by its RFC 7638 thumbprint', async () => {
      const { open } = await setup();
      for (const key of await (await open()).keyStore.getVerificationKeys()) {
        const withoutKid = JSON.stringify({ ...key.publicJwk, kid: undefined });
        expect(key.kid).toBe((await importKey({ publicKey: withoutKid })).kid);
      }
    });

    it('stores no private key in clear', async () => {
      const { open, rows } = await setup();
      await open();
      const stored = await rows();
      expect(JSON.stringify(stored)).not.toMatch(/PRIVATE KEY|"d":/);
      expect(stored.every(row => typeof row.sealed_private === 'string')).toBe(true);
    });

    it('imports the opened bytes without a text copy, and zeroes them', async () => {
      const { open } = await setup();
      const opened: Buffer[] = [];
      await open({
        envelope: {
          ...envelope,
          open: async (...args) => {
            const bytes = await envelope.open(...args);
            bytes.toString = () => expect.unreachable('a string cannot be zeroed');
            opened.push(bytes);
            return bytes;
          },
        },
      });
      expect(opened).toHaveLength(4);
      expect(opened.every(bytes => bytes.every(byte => byte === 0))).toBe(true);
    });
  });

  describe('rotation', () => {
    it('promotes next, keeps the old key for verification, and survives a restart', async () => {
      const { open } = await setup();
      const store = await open();
      const [oldActive, oldNext] = await kids(store, 'access');
      const [oldIdActive, oldIdNext] = await kids(store, 'id');
      await store.rotate(ADMIN);
      for (const opened of [store, await open()]) {
        expect(await activeKid(opened.keyStore)).toBe(oldNext);
        expect(await activeKid(opened.keyStore, 'RS256')).toBe(oldIdNext);
        expect(await verificationKids(opened.keyStore)).toContain(oldActive);
        expect(await verificationKids(opened.keyStore, 'RS256')).toContain(oldIdActive);
        expect(await opened.list()).toHaveLength(6);
      }
    });

    it('drops the private key of a retiring key, in memory and in the database', async () => {
      const { open, rows } = await setup();
      const store = await open();
      const [oldActive] = await kids(store, 'access');
      const [oldIdActive] = await kids(store, 'id');
      await store.rotate(ADMIN);
      const retiring = (await store.keyStore.getVerificationKeys()).filter(
        key => key.status === 'retiring',
      );
      expect(retiring.map(key => key.kid)).toEqual([oldActive, oldIdActive]);
      expect(retiring.map(key => key.privateKey)).toEqual([undefined, undefined]);
      const unsealed = (await rows()).filter(row => row.sealed_private === null);
      expect(unsealed.map(row => row.kid).sort()).toEqual([oldActive, oldIdActive].sort());
    });

    it('publishes active, next, then retiring newest first, the access line before the id line', async () => {
      const { clock, open } = await setup();
      const store = await open();
      const [first] = await kids(store, 'id');
      await store.rotate(ADMIN);
      const [second] = await kids(store, 'id');
      clock.now += 15 * MINUTE;
      await store.rotate(ADMIN);

      const published = await store.keyStore.getVerificationKeys();
      expect(published.map(key => `${key.alg}:${key.status}`)).toEqual([
        'Ed25519:active',
        'Ed25519:next',
        'Ed25519:retiring',
        'RS256:active',
        'RS256:next',
        'RS256:retiring',
        'RS256:retiring',
      ]);
      expect(published.slice(-2).map(key => key.kid)).toEqual([second, first]);
      expect(await verificationKids(store.keyStore, 'RS256')).toEqual(
        published.slice(3).map(key => key.kid),
      );
      expect(await verificationKids((await open()).keyStore)).toEqual(
        published.map(key => key.kid),
      );
    });

    it('drops a retired key after retireAfterMs', async () => {
      const { clock, open } = await setup();
      const store = await open();
      const [oldActive] = await kids(store, 'access');
      const [oldIdActive] = await kids(store, 'id');
      await store.rotate(ADMIN);

      clock.now = START + RETIRE_AFTER_MS.access - 1;
      expect(await verificationKids(store.keyStore)).toContain(oldActive);
      clock.now += 1;
      expect(await verificationKids(store.keyStore)).not.toContain(oldActive);
      expect(await kids(store, 'access')).toHaveLength(2);
      expect(await verificationKids((await open()).keyStore)).not.toContain(oldActive);

      // The other line keeps its own, longer, window.
      clock.now = START + RETIRE_AFTER_MS.id - 1;
      expect(await verificationKids(store.keyStore, 'RS256')).toContain(oldIdActive);
      clock.now += 1;
      expect(await verificationKids(store.keyStore, 'RS256')).not.toContain(oldIdActive);
    });

    it('deletes the expired rows of earlier rotations', async () => {
      const { clock, open, rows } = await setup();
      const store = await open();
      const [oldActive] = await kids(store, 'access');
      const [oldIdActive] = await kids(store, 'id');
      await store.rotate(ADMIN);
      clock.now += 15 * MINUTE; // past the access window, inside the id one
      await store.rotate(ADMIN);
      const stored = (await rows()).map(row => row.kid);
      expect(stored).not.toContain(oldActive);
      expect(stored).toContain(oldIdActive);
      expect(stored).toHaveLength(7);
    });

    it('reports until when a retiring key verifies, for each line', async () => {
      const { open } = await setup();
      const store = await open();
      await store.rotate(ADMIN);
      expect((await store.list()).map(k => [k.line, k.status, k.verifiesUntilMs])).toEqual([
        ['access', 'active', null],
        ['access', 'next', null],
        ['access', 'retiring', START + RETIRE_AFTER_MS.access],
        ['id', 'active', null],
        ['id', 'next', null],
        ['id', 'retiring', START + RETIRE_AFTER_MS.id],
      ]);
    });

    it('reports when each key was created and retired', async () => {
      const { clock, open } = await setup();
      const store = await open();
      clock.now += MINUTE;
      await store.rotate(ADMIN);
      const access = (await store.list()).filter(key => key.line === 'access');
      expect(access).toEqual([
        expect.objectContaining({ status: 'active', createdAtMs: START, retiredAtMs: null }),
        expect.objectContaining({ status: 'next', createdAtMs: clock.now, retiredAtMs: null }),
        expect.objectContaining({ status: 'retiring', createdAtMs: START, retiredAtMs: clock.now }),
      ]);
    });
  });

  describe('rotation interval', () => {
    it('says when the next rotation will be possible', async () => {
      const { clock, open } = await setup();
      const store = await open();
      await store.rotate(ADMIN);
      clock.now += MINUTE + 1;
      await expect(store.rotate(ADMIN)).rejects.toMatchObject({
        name: 'RotationTooSoonError',
        retryAtMs: START + 15 * MINUTE,
        retryAfterSec: 14 * 60,
      });
    });

    it('says that the clock was ahead when the last rotation is dated after now', async () => {
      const { clock, open, rows } = await setup();
      const store = await open();
      clock.now = START + 60 * MINUTE;
      await store.rotate(ADMIN);
      const before = await rows();
      clock.now = START;
      const refused = store.rotate(ADMIN);
      await expect(refused).rejects.toBeInstanceOf(RotationClockError);
      await expect(refused).rejects.toMatchObject({
        lastRotationMs: START + 60 * MINUTE,
        retryAtMs: START + 75 * MINUTE,
      });
      expect(await rows()).toEqual(before);
      // Not ahead when the clock says the same moment.
      clock.now = START + 60 * MINUTE;
      await expect(store.rotate(ADMIN)).rejects.toBeInstanceOf(RotationTooSoonError);
    });

    it('reads the clock once it has the lock: a late one is not told that it was ahead', async () => {
      const { clock, open, pool } = await setup();
      const store = await open();
      await store.rotate(ADMIN);
      clock.now += 15 * MINUTE;
      const holder = await pool.connect();
      await holder.query('BEGIN');
      await holder.query(`SELECT pg_advisory_xact_lock('signing_keys'::regclass::oid::bigint)`);
      const late = expect(store.rotate(ADMIN)).rejects.toBeInstanceOf(RotationTooSoonError);
      await untilBlockedBy(pool, holder);
      // Another server rotated while this one waited.
      clock.now += MINUTE;
      await holder.query(`UPDATE signing_keys SET retired_at_ms = $1 WHERE status = 'retiring'`, [
        clock.now,
      ]);
      await holder.query('COMMIT');
      holder.release();
      await late;
    });

    it('refuses a second rotation within 15 minutes, also after a restart', async () => {
      const { clock, open, rows } = await setup();
      const store = await open();
      await store.rotate(ADMIN);
      clock.now += 15 * MINUTE - 1;
      const before = await rows();
      await expect(store.rotate(ADMIN)).rejects.toThrow(RotationTooSoonError);
      const restarted = await open();
      await expect(restarted.rotate(ADMIN)).rejects.toThrow(RotationTooSoonError);
      expect(await rows()).toEqual(before);
      clock.now += 1;
      await restarted.rotate(ADMIN);
    });

    it('lets exactly one of two concurrent rotations win', async () => {
      const { open, rows } = await setup();
      const store = await open();
      const [, next] = await kids(store, 'access');
      const results = await Promise.allSettled([store.rotate(ADMIN), store.rotate(ADMIN)]);
      expect(results.map(result => result.status).sort()).toEqual(['fulfilled', 'rejected']);
      const lost = results.find(result => result.status === 'rejected');
      expect(lost?.reason).toBeInstanceOf(RotationTooSoonError);
      expect(await activeKid(store.keyStore)).toBe(next);
      expect(await rows()).toHaveLength(6);
    });

    it('lets exactly one of two servers win, and both end with the same keys', async () => {
      const { open, rows, url } = await setup();
      const a = await open();
      const b = await open({ pool: await db.freshPool(url) });
      const results = await Promise.allSettled([a.rotate(ADMIN), b.rotate(ADMIN)]);
      expect(results.map(result => result.status).sort()).toEqual(['fulfilled', 'rejected']);
      expect(await b.list()).toEqual(await a.list());
      expect(await rows()).toHaveLength(6);
    });
  });

  it('a server that did not rotate stays verifiable, and catches up on its own rotate()', async () => {
    const { open, url } = await setup();
    const a = await open();
    const b = await open({ pool: await db.freshPool(url) });
    await a.rotate(ADMIN);
    for (const alg of ['Ed25519', 'RS256'] as const) {
      expect(await verificationKids(a.keyStore)).toContain(await activeKid(b.keyStore, alg));
      expect(await verificationKids(b.keyStore)).toContain(await activeKid(a.keyStore, alg));
    }
    await expect(b.rotate(ADMIN)).rejects.toThrow(RotationTooSoonError);
    expect(await b.list()).toEqual(await a.list());
    expect(await activeKid(b.keyStore, 'RS256')).toBe(await activeKid(a.keyStore, 'RS256'));
  });

  describe('failures', () => {
    it('fails with a clear message and writes nothing when the KEK is wrong', async () => {
      const { open, rows } = await setup();
      await open();
      const before = await rows();
      await expect(open({ envelope: otherEnvelope })).rejects.toThrow(WRONG_KEK);
      expect(await rows()).toEqual(before);
    });

    it('creates no keys with a KEK that does not open the stored secrets', async () => {
      const { open, pool, rows } = await setup();
      await openOrCreateSecret(pool, envelope, 'pepper', () => randomBytes(32));
      await expect(open({ envelope: otherEnvelope })).rejects.toThrow(WRONG_KEK);
      expect(await rows()).toEqual([]);
    });

    it('refuses a sealed key moved to another row', async () => {
      const { open, pool } = await setup();
      const store = await open();
      const [access] = await kids(store, 'access');
      const [id] = await kids(store, 'id');
      await pool.query(
        `UPDATE signing_keys SET sealed_private =
           (SELECT sealed_private FROM signing_keys WHERE kid = $2) WHERE kid = $1`,
        [access, id],
      );
      await expect(open()).rejects.toThrow(WRONG_KEK);
    });

    it('refuses to start without the active or next key of a line', async () => {
      const { open, pool } = await setup();
      await open();
      await pool.query(`DELETE FROM signing_keys WHERE line = 'id' AND status = 'next'`);
      await expect(open()).rejects.toThrow('the database has no next id signing key');
    });

    it('changes nothing when a rotation fails halfway, and can rotate afterwards', async () => {
      const { open, rows } = await setup();
      let broken = false;
      const store = await open({
        envelope: {
          ...envelope,
          seal: async (...args) => {
            if (broken) throw new Error('seal failure');
            return envelope.seal(...args);
          },
        },
      });
      const [before, listed] = [await rows(), await store.list()];
      broken = true;
      await expect(store.rotate(ADMIN)).rejects.toThrow('seal failure');
      expect(await rows()).toEqual(before);
      expect(await store.list()).toEqual(listed);
      broken = false;
      await store.rotate(ADMIN);
    });

    it('survives a connection lost during a rotation', async () => {
      const { open, pool, rows, url } = await setup();
      const name = `rotating-${randomBytes(6).toString('hex')}`;
      const own = new URL(url);
      own.searchParams.set('application_name', name);
      const ownPool = createPool(own.href);
      let drop = false;
      const store = await open({
        pool: ownPool,
        envelope: {
          ...envelope,
          seal: async (...args) => {
            if (drop) {
              await pool.query(
                'SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1',
                [name],
              );
            }
            return envelope.seal(...args);
          },
        },
      });
      const [before, listed] = [await rows(), await store.list()];
      drop = true;
      // Without a listener on the client, the 'error' event would end the process.
      await expect(store.rotate(ADMIN)).rejects.toThrow();
      expect(await rows()).toEqual(before);
      expect(await store.list()).toEqual(listed);
      drop = false;
      await store.rotate(ADMIN);
      await ownPool.end();
    });
  });
});
