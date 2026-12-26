import { randomBytes } from 'node:crypto';
import { importKey, type KeyStore } from '@mik3dev/auth-crypto';
import { createEnvelope, type Envelope, generateKek } from '@mik3dev/auth-envelope';
import { Logger } from '@nestjs/common';
import type { Pool } from 'pg';
import { describe, expect, it, vi } from 'vitest';
import { loseNextCommitReply } from '../../test/lost-commit.js';
import { captureEvents } from '../../test/logs.js';
import { usePgTestDb } from '../../test/test-db.js';
import { createPool } from '../db/pool.js';
import {
  DbKeyStore,
  type KeyLine,
  RotationClockError,
  RotationTooSoonError,
} from './db-key-store.js';
import { openOrCreateSecret } from './sealed-secrets.js';

const db = usePgTestDb();

const WRONG_KEK = 'the KEK does not open the keys stored in the database';
const MINUTE = 60_000;
const RETIRE_AFTER_MS = { access: 10 * MINUTE, id: 725 * MINUTE };
const START = 1_800_000_000_000;

const envelopeWith = (key: string): Envelope =>
  createEnvelope({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] });
const envelope = envelopeWith(generateKek('aes-kw').key);
const otherEnvelope = envelopeWith(generateKek('aes-kw').key);

/** A database, a clock and stores of its own for each test: they run concurrently. */
async function setup() {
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

// Concurrent: most of the time goes into generating RSA keys.
describe.concurrent('DbKeyStore', () => {
  const activeKid = async (store: KeyStore) => (await store.getActiveSigningKey()).kid;
  const verificationKids = async (store: KeyStore) =>
    (await store.getVerificationKeys()).map(key => key.kid);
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
      expect(await activeKid(b.access)).toBe(await activeKid(a.access));
      expect(await b.list()).toEqual(await a.list());
      expect(await rows()).toHaveLength(4);
    });

    it('creates one set of keys when two servers start together', async () => {
      const { open, rows, url } = await setup();
      const [a, b] = await Promise.all([open(), open({ pool: await db.freshPool(url) })]);
      expect(await a.list()).toEqual(await b.list());
      expect(await rows()).toHaveLength(4);
    });

    it('signs with one line per store: 3072-bit RSA for ID tokens', async () => {
      const { open } = await setup();
      const store = await open();
      const access = await store.access.getActiveSigningKey();
      const id = await store.id.getActiveSigningKey();
      expect([access.alg, id.alg]).toEqual(['Ed25519', 'RS256']);
      expect([access.privateKey?.type, id.privateKey?.type]).toEqual(['private', 'private']);
      expect(id.publicKey.asymmetricKeyDetails?.modulusLength).toBe(3072);
      expect(id.warnings).toEqual([]);
    });

    it('names every key by its RFC 7638 thumbprint', async () => {
      const { open } = await setup();
      for (const key of await (await open()).access.getVerificationKeys()) {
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

    it('zeroes the opened bytes of every key', async () => {
      const { open } = await setup();
      const opened: Buffer[] = [];
      await open({
        envelope: {
          ...envelope,
          open: async (...args) => {
            const bytes = await envelope.open(...args);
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
      await store.rotate();
      for (const opened of [store, await open()]) {
        expect(await activeKid(opened.access)).toBe(oldNext);
        expect(await activeKid(opened.id)).toBe(oldIdNext);
        expect(await verificationKids(opened.access)).toContain(oldActive);
        expect(await verificationKids(opened.id)).toContain(oldIdActive);
        expect(await opened.list()).toHaveLength(6);
      }
    });

    it('drops the private key of a retiring key, in memory and in the database', async () => {
      const { open, rows } = await setup();
      const store = await open();
      const [oldActive] = await kids(store, 'access');
      const [oldIdActive] = await kids(store, 'id');
      await store.rotate();
      const retiring = (await store.access.getVerificationKeys()).filter(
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
      await store.rotate();
      const [second] = await kids(store, 'id');
      clock.now += 15 * MINUTE;
      await store.rotate();

      const published = await store.access.getVerificationKeys();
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
      expect(await verificationKids(store.id)).toEqual(published.slice(3).map(key => key.kid));
      expect(await verificationKids((await open()).access)).toEqual(published.map(key => key.kid));
    });

    it('drops a retired key after retireAfterMs', async () => {
      const { clock, open } = await setup();
      const store = await open();
      const [oldActive] = await kids(store, 'access');
      const [oldIdActive] = await kids(store, 'id');
      await store.rotate();

      clock.now = START + RETIRE_AFTER_MS.access - 1;
      expect(await verificationKids(store.access)).toContain(oldActive);
      clock.now += 1;
      expect(await verificationKids(store.access)).not.toContain(oldActive);
      expect(await kids(store, 'access')).toHaveLength(2);
      expect(await verificationKids((await open()).access)).not.toContain(oldActive);

      // The other line keeps its own, longer, window.
      clock.now = START + RETIRE_AFTER_MS.id - 1;
      expect(await verificationKids(store.id)).toContain(oldIdActive);
      clock.now += 1;
      expect(await verificationKids(store.id)).not.toContain(oldIdActive);
    });

    it('deletes the expired rows of earlier rotations', async () => {
      const { clock, open, rows } = await setup();
      const store = await open();
      const [oldActive] = await kids(store, 'access');
      const [oldIdActive] = await kids(store, 'id');
      await store.rotate();
      clock.now += 15 * MINUTE; // past the access window, inside the id one
      await store.rotate();
      const stored = (await rows()).map(row => row.kid);
      expect(stored).not.toContain(oldActive);
      expect(stored).toContain(oldIdActive);
      expect(stored).toHaveLength(7);
    });

    it('reports until when a retiring key verifies, for each line', async () => {
      const { open } = await setup();
      const store = await open();
      await store.rotate();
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
      await store.rotate();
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
      await store.rotate();
      clock.now += MINUTE + 1;
      await expect(store.rotate()).rejects.toMatchObject({
        name: 'RotationTooSoonError',
        retryAtMs: START + 15 * MINUTE,
        retryAfterSec: 14 * 60,
      });
    });

    it('says that the clock was ahead when the last rotation is dated after now', async () => {
      const { clock, open, rows } = await setup();
      const store = await open();
      clock.now = START + 60 * MINUTE;
      await store.rotate();
      const before = await rows();
      clock.now = START;
      const refused = store.rotate();
      await expect(refused).rejects.toBeInstanceOf(RotationClockError);
      await expect(refused).rejects.toMatchObject({
        lastRotationMs: START + 60 * MINUTE,
        retryAtMs: START + 75 * MINUTE,
      });
      expect(await rows()).toEqual(before);
      // Not ahead when the clock says the same moment.
      clock.now = START + 60 * MINUTE;
      await expect(store.rotate()).rejects.toBeInstanceOf(RotationTooSoonError);
    });

    it('refuses a second rotation within 15 minutes, also after a restart', async () => {
      const { clock, open, rows } = await setup();
      const store = await open();
      await store.rotate();
      clock.now += 15 * MINUTE - 1;
      const before = await rows();
      await expect(store.rotate()).rejects.toThrow(RotationTooSoonError);
      const restarted = await open();
      await expect(restarted.rotate()).rejects.toThrow(RotationTooSoonError);
      expect(await rows()).toEqual(before);
      clock.now += 1;
      await restarted.rotate();
    });

    it('lets exactly one of two concurrent rotations win', async () => {
      const { open, rows } = await setup();
      const store = await open();
      const [, next] = await kids(store, 'access');
      const results = await Promise.allSettled([store.rotate(), store.rotate()]);
      expect(results.map(result => result.status).sort()).toEqual(['fulfilled', 'rejected']);
      const lost = results.find(result => result.status === 'rejected');
      expect(lost?.reason).toBeInstanceOf(RotationTooSoonError);
      expect(await activeKid(store.access)).toBe(next);
      expect(await rows()).toHaveLength(6);
    });

    it('lets exactly one of two servers win, and both end with the same keys', async () => {
      const { open, rows, url } = await setup();
      const a = await open();
      const b = await open({ pool: await db.freshPool(url) });
      const results = await Promise.allSettled([a.rotate(), b.rotate()]);
      expect(results.map(result => result.status).sort()).toEqual(['fulfilled', 'rejected']);
      expect(await b.list()).toEqual(await a.list());
      expect(await rows()).toHaveLength(6);
    });
  });

  it('a server that did not rotate stays verifiable, and catches up on its own rotate()', async () => {
    const { open, url } = await setup();
    const a = await open();
    const b = await open({ pool: await db.freshPool(url) });
    await a.rotate();
    for (const line of ['access', 'id'] as const) {
      expect(await verificationKids(a[line])).toContain(await activeKid(b[line]));
      expect(await verificationKids(b[line])).toContain(await activeKid(a[line]));
    }
    await expect(b.rotate()).rejects.toThrow(RotationTooSoonError);
    expect(await b.list()).toEqual(await a.list());
    expect(await activeKid(b.id)).toBe(await activeKid(a.id));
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
      await expect(store.rotate()).rejects.toThrow('seal failure');
      expect(await rows()).toEqual(before);
      expect(await store.list()).toEqual(listed);
      broken = false;
      await store.rotate();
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
      await expect(store.rotate()).rejects.toThrow();
      expect(await rows()).toEqual(before);
      expect(await store.list()).toEqual(listed);
      drop = false;
      await store.rotate();
      await ownPool.end();
    });
  });

  describe('a lost reply to COMMIT', () => {
    it('loads the keys that the database has, before reporting the error', async () => {
      const { open, pool } = await setup();
      const store = await open();
      const [, next] = await kids(store, 'access');
      const [, idNext] = await kids(store, 'id');
      loseNextCommitReply(pool);
      await expect(store.rotate()).rejects.toThrow('reply to COMMIT lost');
      vi.spyOn(pool, 'connect').mockImplementation(() => {
        throw new Error('nothing is read any more');
      });
      expect(await activeKid(store.access)).toBe(next);
      expect(await activeKid(store.id)).toBe(idNext);
    });

    it('signs nothing with the retired key while the database cannot be read', async () => {
      const { open, pool } = await setup();
      const store = await open();
      const [, next] = await kids(store, 'access');
      const [, idNext] = await kids(store, 'id');
      const events = captureEvents('keys.rotated');
      const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => {});
      const down = () => Promise.reject(new Error('the database is down'));
      loseNextCommitReply(pool);
      // The reload after the rotation, and the one before each of the two signatures.
      vi.mocked(pool.connect)
        .mockImplementationOnce(down as never)
        .mockImplementationOnce(down as never)
        .mockImplementationOnce(down as never);

      await expect(store.rotate()).rejects.toThrow('reply to COMMIT lost');
      await expect(activeKid(store.access)).rejects.toThrow('the database is down');
      await expect(activeKid(store.id)).rejects.toThrow('the database is down');
      expect(await activeKid(store.access)).toBe(next);
      expect(await activeKid(store.id)).toBe(idNext);
      expect(warn).toHaveBeenCalledExactlyOnceWith('the signing keys could not be read again');
      // The rotation that nobody could report as done is still in the logs.
      // Only this store's: the tests beside this one log too.
      expect(events().filter(({ accessKid }) => accessKid === next)).toEqual([
        { event: 'keys.rotated', accessKid: next, idKid: idNext, unconfirmed: true },
      ]);
    });
  });
});
