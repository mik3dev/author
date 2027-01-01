import type { KeyStore, SigningAlgorithm } from '@mik3dev/auth-crypto';
import { Logger } from '@nestjs/common';
import type { Request, Response } from 'express';
import type { Pool } from 'pg';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { eventsIn, refuseEvents } from '../../test/audit.js';
import { ADMIN, db, MINUTE, setup } from '../../test/keys.js';
import { failNextCommit, loseNextCommitReply, silenceNextReply } from '../../test/lost-commit.js';
import { captureEvents, captureLogs } from '../../test/logs.js';
import type { Actor } from '../audit/audit-event.js';
import { withRequestAddress } from '../audit/request-address.js';
import {
  type DbKeyStore,
  type KeyLine,
  RotationClockError,
  RotationTooSoonError,
} from './db-key-store.js';
import { withKeyLock } from './sealed-secrets.js';

const OTHER_ADMIN: Actor = {
  actorId: '00000000-0000-4000-8000-0000000000a2',
  sid: '00000000-0000-4000-8000-0000000000b2',
};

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
      {
        event: 'keys.rotated',
        adminId: ADMIN.actorId,
        accessKid: next,
        idKid: idNext,
        unconfirmed: true,
      },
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
      {
        event: 'keys.rotated',
        adminId: ADMIN.actorId,
        accessKid: next,
        idKid: idNext,
        unconfirmed: true,
      },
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
    adminId: ADMIN.actorId,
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

    await expect(store.rotate(OTHER_ADMIN)).rejects.toBeInstanceOf(RotationTooSoonError);
    await store.list();
    expect(events()).toEqual([late(next, idNext)]);
  });

  it('is written before that of a later rotation, which would hide it', async () => {
    const { store, pool, clock, next, idNext } = await opened();
    const events = captureEvents('keys.rotated');
    loseReplyAndReading(pool);
    await expect(store.rotate(ADMIN)).rejects.toThrow('reply to COMMIT lost');
    clock.now += 15 * MINUTE;

    await store.rotate(OTHER_ADMIN);
    const second = {
      accessKid: await activeKid(store.keyStore),
      idKid: await activeKid(store.keyStore, 'RS256'),
    };
    expect(events()).toEqual([
      late(next, idNext),
      { event: 'keys.rotated', adminId: OTHER_ADMIN.actorId, ...second },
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

/** As in a request from that address. */
const from = <T>(ip: string, run: () => Promise<T>): Promise<T> =>
  new Promise(resolve => {
    withRequestAddress({ ip } as Request, {} as Response, () => resolve(run()));
  });

describe('the event of a rotation', () => {
  const [HERE, ELSEWHERE] = ['10.0.0.1', '10.0.0.2'];
  const rowOf = ({ actorId, sid }: Actor, ip: string, accessKid: string, idKid: string) => ({
    action: 'keys.rotated',
    outcome: 'ok',
    actor_id: actorId,
    user_id: null,
    client_id: null,
    sid,
    ip,
    details: { accessKid, idKid },
  });

  it.each<[string, (store: DbKeyStore) => Promise<unknown>]>([
    ['another request', store => from(ELSEWHERE, () => store.list())],
    ['no request', store => store.keyStore.getActiveSigningKey()],
  ])('is there at once, and %s logs it later as it is', async (_, read) => {
    const { store, pool, next, idNext } = await opened();
    const log = captureLogs();
    loseReplyAndReading(pool);
    await expect(from(HERE, () => store.rotate(ADMIN))).rejects.toThrow('reply to COMMIT lost');
    const [row, ...others] = await eventsIn(pool);
    expect(others).toEqual([]);
    expect(row).toMatchObject(rowOf(ADMIN, HERE, next, idNext));
    expect(log.raw()).toEqual([]);

    await read(store);
    await store.list();
    expect(log.raw()).toEqual([
      {
        event: 'keys.rotated',
        adminId: ADMIN.actorId,
        accessKid: next,
        idKid: idNext,
        unconfirmed: true,
        at: row!.at.toISOString(),
        ip: HERE,
        auditId: row!.id,
      },
    ]);
    expect(await eventsIn(pool)).toEqual([row]);
  });

  it('is its own when a later rotation is what logs the one in doubt', async () => {
    const { store, pool, clock, next, idNext } = await opened();
    const log = captureLogs();
    loseReplyAndReading(pool);
    await expect(from(HERE, () => store.rotate(ADMIN))).rejects.toThrow('reply to COMMIT lost');
    clock.now += 15 * MINUTE;
    await from(ELSEWHERE, () => store.rotate(OTHER_ADMIN));

    const rows = await eventsIn(pool);
    const [access, id] = [
      await activeKid(store.keyStore),
      await activeKid(store.keyStore, 'RS256'),
    ];
    expect(rows).toMatchObject([
      rowOf(ADMIN, HERE, next, idNext),
      rowOf(OTHER_ADMIN, ELSEWHERE, access, id),
    ]);
    expect(log.raw().map(({ auditId, ip, unconfirmed }) => [auditId, ip, unconfirmed])).toEqual([
      [rows[0]!.id, HERE, true],
      [rows[1]!.id, ELSEWHERE, undefined],
    ]);
  });

  it('is not there when the COMMIT never arrived, and nor is its line', async () => {
    const { store, pool } = await opened();
    const log = captureLogs();
    failNextCommit(pool);
    await expect(store.rotate(ADMIN)).rejects.toThrow('COMMIT was not received');
    await store.list();
    expect(await eventsIn(pool)).toEqual([]);
    expect(log.raw()).toEqual([]);
  });

  it('is not written for a rotation that is refused', async () => {
    const { store, pool, clock } = await opened();
    const log = captureLogs();
    await store.rotate(ADMIN);
    const earlier = await eventsIn(pool);
    expect(earlier).toHaveLength(1);
    await expect(store.rotate(OTHER_ADMIN)).rejects.toBeInstanceOf(RotationTooSoonError);
    clock.now -= MINUTE;
    await expect(store.rotate(OTHER_ADMIN)).rejects.toBeInstanceOf(RotationClockError);
    expect(await eventsIn(pool)).toEqual(earlier);
    expect(log.raw()).toHaveLength(1);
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
  const damageKey = (pool: Pool): Promise<unknown> =>
    pool.query(
      `UPDATE signing_keys SET sealed_private = 'damaged' WHERE line = 'id' AND status = 'next'`,
    );

  it.each<[string, (pool: Pool) => Promise<unknown>, string]>([
    ['the new keys cannot be loaded', damageKey, 'the KEK does not open'],
    [
      'its event cannot be written',
      pool => refuseEvents(pool, 'keys.rotated'),
      'violates check constraint',
    ],
  ])('leaves nothing in doubt, and signing reads no database: %s', async (_, spoil, message) => {
    const { store, pool, rows } = await opened();
    const signing = await activeKid(store.keyStore);
    await spoil(pool);
    const before = await rows();
    const connect = vi.spyOn(pool, 'connect');
    await expect(store.rotate(ADMIN)).rejects.toThrow(message);
    expect(await activeKid(store.keyStore)).toBe(signing);
    await store.keyStore.getActiveSigningKey('RS256');
    expect(await store.list()).toHaveLength(4);
    expect(connect).toHaveBeenCalledOnce(); // by the rotation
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
