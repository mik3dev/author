import type { KeyStore } from '@mik3dev/auth-crypto';
import { Logger } from '@nestjs/common';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { db, setup } from '../../test/keys.js';
import { loseNextCommitReply, silenceNextReply } from '../../test/lost-commit.js';
import { captureEvents } from '../../test/logs.js';
import type { DbKeyStore, KeyLine } from './db-key-store.js';
import { withKeyLock } from './sealed-secrets.js';

// Not concurrent: these tests spy on the logger, which is shared, and Vitest clears every mock when
// a test starts.
afterEach(() => {
  vi.restoreAllMocks();
});

const activeKid = async (store: KeyStore) => (await store.getActiveSigningKey()).kid;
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
    await expect(store.rotate()).rejects.toThrow('reply to COMMIT lost');
    vi.spyOn(pool, 'connect').mockImplementation(() => {
      throw new Error('nothing is read any more');
    });
    expect(await activeKid(store.access)).toBe(next);
    expect(await activeKid(store.id)).toBe(idNext);
  });

  it('is noticed when it just never comes: COMMIT is waited for 5 s', async () => {
    const { store, pool, next, idNext } = await opened();
    const events = captureEvents('keys.rotated');
    silenceNextReply(pool, 'COMMIT');
    const started = Date.now();
    await expect(store.rotate()).rejects.toThrow('Query read timeout');
    expect(Date.now() - started).toBeGreaterThan(4_000);
    expect(await activeKid(store.access)).toBe(next);
    expect(await activeKid(store.id)).toBe(idNext);
    expect(events()).toHaveLength(1);
  }, 20_000);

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

    await expect(store.rotate()).rejects.toThrow('reply to COMMIT lost');
    await expect(activeKid(store.access)).rejects.toThrow('the database is down');
    await expect(activeKid(store.id)).rejects.toThrow('the database is down');
    expect(await activeKid(store.access)).toBe(next);
    expect(await activeKid(store.id)).toBe(idNext);
    expect(warn).toHaveBeenCalledWith('the signing keys could not be read again');
    // The rotation that nobody could report as done is still in the logs.
    expect(events()).toEqual([
      { event: 'keys.rotated', accessKid: next, idKid: idNext, unconfirmed: true },
    ]);
  });
});

describe('a rotation that fails before COMMIT', () => {
  it('leaves nothing in doubt: signing goes on without reading the database', async () => {
    const { store, pool, rows } = await opened();
    const signing = await activeKid(store.access);
    await pool.query(
      `UPDATE signing_keys SET sealed_private = 'damaged' WHERE line = 'id' AND status = 'next'`,
    );
    const before = await rows();
    await expect(store.rotate()).rejects.toThrow('the KEK does not open');
    const connect = vi.spyOn(pool, 'connect');
    expect(await activeKid(store.access)).toBe(signing);
    await store.id.getActiveSigningKey();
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
    await expect(store.rotate()).rejects.toThrow('reply to COMMIT lost');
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
      Array.from({ length: 12 }, () => store.access.getActiveSigningKey()),
    );
    const took = Date.now() - started;
    done.resolve();
    await holder;

    expect(signatures.map(result => result.status)).toEqual(Array(12).fill('rejected'));
    expect(connect).toHaveBeenCalledTimes(1);
    expect(warn).toHaveBeenCalledExactlyOnceWith('the signing keys could not be read again');
    expect(took).toBeGreaterThan(4_000);
    expect(took).toBeLessThan(8_000);
  }, 20_000);
});
