import type { KeyStore } from '@mik3dev/auth-crypto';
import { Logger } from '@nestjs/common';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setup } from '../../test/keys.js';
import { loseNextCommitReply } from '../../test/lost-commit.js';
import { captureEvents } from '../../test/logs.js';
import type { DbKeyStore, KeyLine } from './db-key-store.js';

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
