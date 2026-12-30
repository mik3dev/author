import { randomUUID } from 'node:crypto';
import { Logger } from '@nestjs/common';
import type { Pool } from 'pg';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  refreshTokenStoreContract,
  tokenRevocationStoreContract,
} from '../../test/store.contract.js';
import { usePgTestDb } from '../../test/test-db.js';
import { inTransaction } from '../db/pool.js';
import { newOpaque, sha256Hex } from '../opaque.js';
import { PgRefreshTokenStore } from './pg-refresh-token.store.js';
import { PgTokenRevocationStore } from './pg-token-revocation.store.js';

const db = usePgTestDb();
const HOUR = 3_600_000;

let pool: Pool;
let store: PgRefreshTokenStore;
let log: ReturnType<typeof vi.spyOn>;
beforeAll(async () => {
  pool = await db.freshPool();
  store = new PgRefreshTokenStore(pool);
});
beforeEach(() => {
  log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

const emptied = async <T>(emptyStore: T): Promise<T> => {
  await pool.query('TRUNCATE refresh_tokens, revoked_families, revoked_jtis');
  return emptyStore;
};
refreshTokenStoreContract(() => emptied(store));
tokenRevocationStoreContract(() => emptied(new PgTokenRevocationStore(pool)));

interface Saved {
  token: string;
  familyId: string;
  clientId: string;
  sid: string;
  subject: string;
}

/** Saves what the library saves for a session of an app. */
async function save(changes: Partial<Saved> = {}): Promise<Saved> {
  const saved = {
    token: newOpaque(),
    familyId: randomUUID(),
    clientId: randomUUID(),
    sid: randomUUID(),
    subject: randomUUID(),
    ...changes,
  };
  await store.save({
    tokenHash: sha256Hex(saved.token),
    familyId: saved.familyId,
    expiresAt: Date.now() + HOUR,
    familyExpiresAt: Date.now() + 2 * HOUR,
    session: {
      subject: saved.subject,
      amr: ['pwd'],
      authTimeSec: 1,
      scope: 'openid notes:read',
      claims: { client_id: saved.clientId, sid: saved.sid },
    },
  });
  return saved;
}

const rowOf = async ({ token }: Saved) =>
  (await pool.query('SELECT * FROM refresh_tokens WHERE token_hash = $1', [sha256Hex(token)]))
    .rows[0];
const consume = ({ token }: Saved) => store.consume(sha256Hex(token), Date.now());
const isRevoked = async (saved: Saved) => (await consume(saved)).status === 'invalid';

describe('PgRefreshTokenStore', () => {
  it('writes the client and the SSO session of the claims into their columns', async () => {
    const saved = await save();
    const { token, familyId, clientId, sid, subject } = saved;
    const row = await rowOf(saved);
    expect(row).toMatchObject({ family_id: familyId, client_id: clientId, sid, subject });
    expect(JSON.stringify(row)).not.toContain(token);
  });

  it('keeps no session data of a consumed token', async () => {
    const saved = await save();
    await consume(saved);
    const { clientId, sid } = saved;
    expect(await rowOf(saved)).toMatchObject({ session: null, client_id: clientId, sid });
  });

  it('peeks without changing anything; the scope is gone once consumed', async () => {
    const saved = await save();
    const { token, clientId, familyId } = saved;
    const before = await rowOf(saved);
    const scope = ['openid', 'notes:read'];
    expect(await store.peek(token)).toStrictEqual({ clientId, familyId, scope });
    expect(await rowOf(saved)).toEqual(before);
    expect((await consume(saved)).status).toBe('ok');
    const consumed = await rowOf(saved);
    expect(await store.peek(token)).toStrictEqual({ clientId, familyId });
    expect(await rowOf(saved)).toEqual(consumed);
    expect(log).not.toHaveBeenCalled();
  });

  it('peeks at nothing for a token it does not know', async () => {
    const saved = await save();
    for (const token of [newOpaque(), '', '\u0000', sha256Hex(saved.token)]) {
      expect(await store.peek(token)).toBeUndefined();
    }
  });

  it('logs a reused token with its user and client, and never the token', async () => {
    const saved = await save();
    await consume(saved);
    expect(log).not.toHaveBeenCalled();
    expect(await consume(saved)).toEqual({ status: 'reused', familyId: saved.familyId });
    expect(log).toHaveBeenCalledOnce();
    expect(JSON.parse(String(log.mock.calls[0]![0]))).toEqual({
      event: 'refresh.reused',
      userId: saved.subject,
      clientId: saved.clientId,
    });
  });

  it('ends the family of a used token that comes back expired, and logs it once', async () => {
    const saved = await save();
    const { familyId, subject: userId, clientId } = saved;
    const [next, other] = [await save({ familyId }), await save()];
    await consume(saved);
    const late = () => store.consume(sha256Hex(saved.token), Date.now() + 2 * HOUR);
    expect(await late()).toEqual({ status: 'invalid' });
    expect(await late()).toEqual({ status: 'invalid' });
    expect(log.mock.calls.map((call: unknown[]) => JSON.parse(String(call[0])))).toEqual([
      { event: 'refresh.reused', userId, clientId },
    ]);
    expect(await isRevoked(next)).toBe(true);
    expect(await isRevoked(other)).toBe(false);
  });

  it('ends nothing for an expired token that was never used', async () => {
    const saved = await save();
    const next = await save({ familyId: saved.familyId });
    const late = await store.consume(sha256Hex(saved.token), Date.now() + 2 * HOUR);
    expect(late).toEqual({ status: 'invalid' });
    expect(log).not.toHaveBeenCalled();
    expect(await isRevoked(next)).toBe(false);
  });

  it.each([
    ['revokeBySid', 'sid'],
    ['revokeByClient', 'clientId'],
    ['revokeSubject', 'subject'],
  ] as const)('%s revokes those families only, consumed ones too', async (method, field) => {
    const first = await save();
    const same = await save({ [field]: first[field] });
    const rotated = await save({ [field]: first[field] });
    await consume(rotated);
    const other = await save();
    const before = Date.now();
    await store[method](first[field]);
    for (const saved of [first, same, rotated]) expect(await isRevoked(saved)).toBe(true);
    expect(await isRevoked(other)).toBe(false);
    const { rows } = await pool.query(
      'SELECT revoked_at FROM revoked_families WHERE family_id = ANY($1)',
      [[first, same, rotated].map(({ familyId }) => familyId)],
    );
    expect(rows).toHaveLength(3);
    for (const { revoked_at } of rows) {
      expect(revoked_at).toBeGreaterThanOrEqual(before);
      expect(revoked_at).toBeLessThanOrEqual(Date.now());
    }
    await store[method](first[field]); // again: nothing to do
  });

  it('remembers when a single family was revoked first', async () => {
    const { familyId } = await save();
    const revokedAt = async () =>
      (await pool.query('SELECT revoked_at FROM revoked_families WHERE family_id = $1', [familyId]))
        .rows[0].revoked_at;
    const before = Date.now();
    await store.revokeFamily(familyId);
    const first = await revokedAt();
    expect(first).toBeGreaterThanOrEqual(before);
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + HOUR });
    await store.revokeFamily(familyId);
    vi.useRealTimers();
    expect(await revokedAt()).toBe(first);
  });

  it.each([
    ['revokeBySid', 'sid'],
    ['revokeByClient', 'clientId'],
    ['revokeSubject', 'subject'],
  ] as const)('%s takes part in the transaction it is given', async (method, field) => {
    const saved = await save();
    const undone = inTransaction(pool, async client => {
      await store[method](saved[field], client);
      const { rowCount } = await client.query('SELECT FROM revoked_families WHERE family_id = $1', [
        saved.familyId,
      ]);
      expect(rowCount).toBe(1);
      throw new Error('undo');
    });
    await expect(undone).rejects.toThrow('undo');
    expect(await isRevoked(saved)).toBe(false);
  });

  // The order that two of them must share, or they can deadlock.
  it('writes the families in order', async () => {
    const sid = randomUUID();
    await Promise.all(Array.from({ length: 200 }, () => save({ sid })));
    // As autovacuum does. Without statistics, Postgres happens to sort them for the DISTINCT.
    await pool.query('ANALYZE refresh_tokens');
    await store.revokeBySid(sid);
    const { rows } = await pool.query(
      `SELECT array_agg(family_id ORDER BY r.ctid) = array_agg(family_id ORDER BY family_id) AS sorted,
              count(*)::int
         FROM revoked_families r JOIN refresh_tokens USING (family_id) WHERE sid = $1`,
      [sid],
    );
    expect(rows).toEqual([{ sorted: true, count: 200 }]);
  });

  it('revokes overlapping sets of families at the same time without a deadlock', async () => {
    const [clientId, sid] = [randomUUID(), randomUUID()];
    const saved = await Promise.all(Array.from({ length: 50 }, () => save({ clientId, sid })));
    await Promise.all([
      store.revokeByClient(clientId),
      store.revokeBySid(sid),
      store.revokeByClient(clientId),
      store.revokeBySid(sid),
    ]);
    for (const one of saved) expect(await isRevoked(one)).toBe(true);
  });
});
