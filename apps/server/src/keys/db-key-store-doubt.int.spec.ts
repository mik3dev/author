import type { KeyStore, SigningAlgorithm } from '@mik3dev/auth-crypto';
import { Logger } from '@nestjs/common';
import type { Pool } from 'pg';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ADMIN, db, MINUTE, setup } from '../../test/keys.js';
import { failNextCommit, loseNextCommitReply, silenceNextReply } from '../../test/lost-commit.js';
import { captureEvents } from '../../test/logs.js';
import { type DbKeyStore, type KeyLine, RotationTooSoonError } from './db-key-store.js';
import { withKeyLock } from './sealed-secrets.js';

// Not concurrent: these tests spy on the logger, which is shared, and Vitest clears every mock when
// a test starts.
afterEach(() => {
  vi.restoreAllMocks();
});

const activeKid = async (store: KeyStore, alg?: SigningAlgorithm) =>
  (await store.getActiveSigningKey(alg)).kid;
const kids = async (store: DbKeyStore, line: KeyLine) =>
  (await store.list()).filter(key => key.line === line).map(key => key.kid);

/** An opened store, and the kids that a rotation would make active. */
async function opened() {
  const made = await setup();
  const store = await made.open();
  const [, next] = await kids(store, 'access');
  const [, idNext] = await kids(store, 'id');
  return { ...made, store, next: next!, idNext: idNext! };
}

describe('a lost reply to COMMIT', () => {
  it('loads the keys that the database has, before reporting the error', async () => {
    const { store, pool, next, idNext } = await opened();
    captureEvents('keys.rotated');
    loseNextCommitReply(pool);
    await expect(store.rotate(ADMIN)).rejects.toThrow('reply to COMMIT lost');
    vi.spyOn(pool, 'connect').mockImplementation(() => {
      throw new Error('nothing is read any more');
    });
    expect(await activeKid(store.keyStore)).toBe(next);
    expect(await activeKid(store.keyStore, 'RS256')).toBe(idNext);
  });

  it('is noticed when it just never comes: COMMIT is waited for 5 s', async () => {
    const { store, pool, next, idNext } = await opened();
    const events = captureEvents('keys.rotated');
    silenceNextReply(pool, 'COMMIT');
    const started = Date.now();
    await expect(store.rotate(ADMIN)).rejects.toThrow('Query read timeout');
    const waited = Date.now() - started;
    expect(waited).toBeGreaterThan(4_000);
    expect(waited).toBeLessThan(10_000); // the pool's own limit, 11 s, gives the same error
    expect(await activeKid(store.keyStore)).toBe(next);
    expect(await activeKid(store.keyStore, 'RS256')).toBe(idNext);
    expect(events()).toEqual([
      { event: 'keys.rotated', adminId: ADMIN, accessKid: next, idKid: idNext, unconfirmed: true },
    ]);
  });

  it('signs nothing with the retired key while the database cannot be read', async () => {
    const { store, pool, next, idNext } = await opened();
    const events = captureEvents('keys.rotated');
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => {});
    const down = () => Promise.reject(new Error('the database is down'));
    loseNextCommitReply(pool);
    // The reload after the rotation, and the one before each of the two signatures.
    vi.mocked(pool.connect)
      .mockImplementationOnce(down as never)
      .mockImplementationOnce(down as never)
      .mockImplementationOnce(down as never);

    await expect(store.rotate(ADMIN)).rejects.toThrow('reply to COMMIT lost');
    await expect(activeKid(store.keyStore)).rejects.toThrow('the database is down');
    await expect(activeKid(store.keyStore, 'RS256')).rejects.toThrow('the database is down');
    expect(await activeKid(store.keyStore)).toBe(next);
    expect(await activeKid(store.keyStore, 'RS256')).toBe(idNext);
    expect(warn).toHaveBeenCalledWith('the signing keys could not be read again');
    // The rotation that nobody could report as done is still in the logs.
    expect(events()).toEqual([
      { event: 'keys.rotated', adminId: ADMIN, accessKid: next, idKid: idNext, unconfirmed: true },
    ]);
  });
});

/** A rotation that is done, whose reply is lost, and the database cannot be read after it. */
function loseReplyAndReading(pool: Pool): void {
  vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => {});
  loseNextCommitReply(pool);
  vi.mocked(pool.connect).mockImplementationOnce((() =>
    Promise.reject(new Error('the database is down'))) as never);
}

describe('the log of a rotation in doubt', () => {
  const late = (accessKid: string, idKid: string) => ({
    event: 'keys.rotated',
    adminId: ADMIN,
    accessKid,
    idKid,
    unconfirmed: true,
  });

  it('is written once when the next click is what notices it', async () => {
    const { store, pool, next, idNext } = await opened();
    const events = captureEvents('keys.rotated');
    loseReplyAndReading(pool);
    await expect(store.rotate(ADMIN)).rejects.toThrow('reply to COMMIT lost');
    expect(events()).toEqual([]);

    await expect(store.rotate('admin-2')).rejects.toBeInstanceOf(RotationTooSoonError);
    await store.list();
    expect(events()).toEqual([late(next, idNext)]);
  });

  it('is written before that of a later rotation, which would hide it', async () => {
    const { store, pool, clock, next, idNext } = await opened();
    const events = captureEvents('keys.rotated');
    loseReplyAndReading(pool);
    await expect(store.rotate(ADMIN)).rejects.toThrow('reply to COMMIT lost');
    clock.now += 15 * MINUTE;

    await store.rotate('admin-2');
    const second = {
      accessKid: await activeKid(store.keyStore),
      idKid: await activeKid(store.keyStore, 'RS256'),
    };
    expect(events()).toEqual([
      late(next, idNext),
      { event: 'keys.rotated', adminId: 'admin-2', ...second },
    ]);
  });

  it('says nothing about a rotation that did not happen', async () => {
    const { store, pool, rows } = await opened();
    const events = captureEvents('keys.rotated');
    const [signing, before] = [await activeKid(store.keyStore), await rows()];
    failNextCommit(pool);
    await expect(store.rotate(ADMIN)).rejects.toThrow('COMMIT was not received');
    expect(await activeKid(store.keyStore)).toBe(signing);
    expect(await rows()).toEqual(before);
    expect(events()).toEqual([]);
  });
});

describe('the published keys while a rotation is in doubt', () => {
  const published = async (store: KeyStore) =>
    (await store.getVerificationKeys()).map(key => key.kid);

  it('are read again, so that the new next one is known before it signs', async () => {
    const { store, pool, open } = await opened();
    captureEvents('keys.rotated');
    loseReplyAndReading(pool);
    await expect(store.rotate(ADMIN)).rejects.toThrow('reply to COMMIT lost');
    const inDatabase = await published((await open()).keyStore);
    expect(await published(store.keyStore)).toEqual(inDatabase);
  });

  it('are served well before a client gives up, while the reading still waits', async () => {
    const { store, pool, url, open } = await opened();
    captureEvents('keys.rotated');
    const loaded = await published(store.keyStore);
    loseReplyAndReading(pool);
    await expect(store.rotate(ADMIN)).rejects.toThrow('reply to COMMIT lost');
    const inDatabase = await published((await open()).keyStore);

    const held = Promise.withResolvers<void>();
    const done = Promise.withResolvers<void>();
    const holder = withKeyLock(await db.freshPool(url), async () => {
      held.resolve();
      await done.promise;
    });
    await held.promise;
    const started = Date.now();
    expect(await published(store.keyStore)).toEqual(loaded);
    expect(Date.now() - started).toBeLessThan(3_000);

    done.resolve();
    await holder;
    expect(await published(store.keyStore)).toEqual(inDatabase);
  });

  it('are the loaded ones while the database cannot be read', async () => {
    const { store, pool } = await opened();
    const loaded = await published(store.keyStore);
    loseReplyAndReading(pool);
    await expect(store.rotate(ADMIN)).rejects.toThrow('reply to COMMIT lost');
    vi.mocked(pool.connect).mockImplementationOnce((() =>
      Promise.reject(new Error('the database is down'))) as never);
    expect(await published(store.keyStore)).toEqual(loaded);
  });
});

describe('a rotation that fails before COMMIT', () => {
  it('leaves nothing in doubt: signing goes on without reading the database', async () => {
    const { store, pool, rows } = await opened();
    const signing = await activeKid(store.keyStore);
    await pool.query(
      `UPDATE signing_keys SET sealed_private = 'damaged' WHERE line = 'id' AND status = 'next'`,
    );
    const before = await rows();
    await expect(store.rotate(ADMIN)).rejects.toThrow('the KEK does not open');
    const connect = vi.spyOn(pool, 'connect');
    expect(await activeKid(store.keyStore)).toBe(signing);
    await store.keyStore.getActiveSigningKey('RS256');
    expect(await store.list()).toHaveLength(4);
    expect(connect).not.toHaveBeenCalled();
    expect(await rows()).toEqual(before);
  });
});

describe('reading the keys again', () => {
  it('uses one connection for all who wait, and gives up after about 5 s', async () => {
    const { store, pool, url } = await opened();
    captureEvents('keys.rotated');
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => {});
    loseNextCommitReply(pool);
    vi.mocked(pool.connect).mockImplementationOnce((() =>
      Promise.reject(new Error('the database is down'))) as never);
    await expect(store.rotate(ADMIN)).rejects.toThrow('reply to COMMIT lost');
    warn.mockClear();

    const held = Promise.withResolvers<void>();
    const done = Promise.withResolvers<void>();
    const holder = withKeyLock(await db.freshPool(url), async () => {
      held.resolve();
      await done.promise;
    });
    await held.promise;
    const connect = vi.spyOn(pool, 'connect');
    connect.mockClear();
    const started = Date.now();
    const signatures = await Promise.allSettled(
      Array.from({ length: 12 }, () => store.keyStore.getActiveSigningKey()),
    );
    const took = Date.now() - started;
    done.resolve();
    await holder;

    expect(signatures.map(result => result.status)).toEqual(Array(12).fill('rejected'));
    expect(connect).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledExactlyOnceWith('the signing keys could not be read again');
    expect(took).toBeGreaterThan(4_000);
    expect(took).toBeLessThan(8_000);
  });
});
