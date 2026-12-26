import type {
  RefreshTokenRecord,
  RefreshTokenStore,
  TokenRevocationStore,
} from '@mik3dev/nestjs-auth';
import { describe, expect, it } from 'vitest';

// Copied from the library example's `src/storage/store.contract.ts`, without the users part.

const T0 = 1_800_000_000_000;
const TTL = 3_600_000;

let counter = 0;
const record = (over: Partial<RefreshTokenRecord> = {}): RefreshTokenRecord => {
  counter += 1;
  return {
    tokenHash: `hash-${counter}-${Math.random().toString(16).slice(2)}`,
    familyId: `family-${counter}-${Math.random().toString(16).slice(2)}`,
    expiresAt: T0 + TTL,
    familyExpiresAt: T0 + 2 * TTL,
    session: {
      subject: 'user-1',
      amr: ['pwd'],
      authTimeSec: T0 / 1000,
      roles: ['admin'],
      claims: { a: 1 },
    },
    ...over,
  };
};

/** Scenarios every RefreshTokenStore must pass. */
export function refreshTokenStoreContract(make: () => Promise<RefreshTokenStore>): void {
  describe('RefreshTokenStore contract', () => {
    it('save then consume returns the record once, then reports reuse', async () => {
      const store = await make();
      const rec = record();
      await store.save(rec);
      expect(await store.consume(rec.tokenHash, T0)).toEqual({ status: 'ok', record: rec });
      expect(await store.consume(rec.tokenHash, T0 + 1)).toEqual({
        status: 'reused',
        familyId: rec.familyId,
      });
    });

    it('keeps familyExpiresAt undefined when the record has none', async () => {
      const store = await make();
      const rest = record({ familyExpiresAt: undefined });
      delete rest.familyExpiresAt;
      await store.save(rest);
      const result = await store.consume(rest.tokenHash, T0);
      expect(result).toEqual({ status: 'ok', record: rest });
    });

    it('keeps fractional milliseconds: expiresAt 1000.5 is expired at 1000.7', async () => {
      const store = await make();
      const rec = record({ expiresAt: 1000.5, familyExpiresAt: 2000.25 });
      const live = record({ expiresAt: 1000.5 });
      await store.save(rec);
      await store.save(live);
      expect(await store.consume(live.tokenHash, 1000.4)).toEqual({ status: 'ok', record: live });
      expect(await store.consume(rec.tokenHash, 1000.7)).toEqual({ status: 'invalid' });
    });

    it('round-trips a NUL character in a claim', async () => {
      const store = await make();
      const base = record();
      const rec = { ...base, session: { ...base.session, claims: { note: 'a\u0000b' } } };
      await store.save(rec);
      expect(await store.consume(rec.tokenHash, T0)).toEqual({ status: 'ok', record: rec });
    });

    it('treats an unknown hash as invalid', async () => {
      const store = await make();
      expect(await store.consume('nope', T0)).toEqual({ status: 'invalid' });
    });

    it('lets exactly one of 20 concurrent consumes win', async () => {
      const store = await make();
      const rec = record();
      await store.save(rec);
      const results = await Promise.all(
        Array.from({ length: 20 }, () => store.consume(rec.tokenHash, T0)),
      );
      expect(results.filter(r => r.status === 'ok')).toHaveLength(1);
      expect(results.filter(r => r.status === 'reused')).toHaveLength(19);
    });

    it('expires at and after expiresAt, consumed or not', async () => {
      const store = await make();
      const fresh = record();
      const used = record();
      await store.save(fresh);
      await store.save(used);
      await store.consume(used.tokenHash, T0);
      expect(await store.consume(fresh.tokenHash, fresh.expiresAt)).toEqual({ status: 'invalid' });
      expect(await store.consume(used.tokenHash, used.expiresAt)).toEqual({ status: 'invalid' });
      const last = record();
      await store.save(last);
      expect((await store.consume(last.tokenHash, last.expiresAt - 1)).status).toBe('ok');
    });

    it('does not burn a token on a non-finite clock', async () => {
      const store = await make();
      const rec = record();
      await store.save(rec);
      expect(await store.consume(rec.tokenHash, Number.NaN)).toEqual({ status: 'invalid' });
      expect(await store.consume(rec.tokenHash, Number.POSITIVE_INFINITY)).toEqual({
        status: 'invalid',
      });
      expect((await store.consume(rec.tokenHash, T0)).status).toBe('ok');
    });

    it('re-saving a hash does not reset its consumed state', async () => {
      const store = await make();
      const rec = record();
      await store.save(rec);
      await store.consume(rec.tokenHash, T0);
      await store.save(rec);
      expect((await store.consume(rec.tokenHash, T0 + 1)).status).toBe('reused');
    });

    it('revokeFamily kills consumed and live tokens and any saved later', async () => {
      const store = await make();
      const first = record();
      await store.save(first);
      await store.consume(first.tokenHash, T0);
      const second = record({ familyId: first.familyId });
      await store.save(second);
      await store.revokeFamily(first.familyId);
      expect(await store.consume(first.tokenHash, T0 + 1)).toEqual({ status: 'invalid' });
      expect(await store.consume(second.tokenHash, T0 + 1)).toEqual({ status: 'invalid' });
      const late = record({ familyId: first.familyId });
      await store.save(late);
      expect(await store.consume(late.tokenHash, T0 + 2)).toEqual({ status: 'invalid' });
    });

    it('revokeFamily leaves other families alone', async () => {
      const store = await make();
      const a = record();
      const b = record();
      await store.save(a);
      await store.save(b);
      await store.revokeFamily(a.familyId);
      expect((await store.consume(b.tokenHash, T0)).status).toBe('ok');
    });

    it('revokeSubject kills the existing families of the subject, not a later login or other subjects', async () => {
      const store = await make();
      const mine = record();
      const consumed = record();
      const other = record({ session: { ...record().session, subject: 'user-2' } });
      await store.save(mine);
      await store.save(consumed);
      await store.save(other);
      await store.consume(consumed.tokenHash, T0);
      await store.revokeSubject('user-1');
      expect(await store.consume(mine.tokenHash, T0 + 1)).toEqual({ status: 'invalid' });
      expect(await store.consume(consumed.tokenHash, T0 + 1)).toEqual({ status: 'invalid' });
      expect((await store.consume(other.tokenHash, T0 + 1)).status).toBe('ok');
      const later = record();
      await store.save(later);
      expect((await store.consume(later.tokenHash, T0 + 2)).status).toBe('ok');
    });

    it('revokeSubject catches a successor saved after the revoke into a family it revoked', async () => {
      const store = await make();
      const first = record();
      await store.save(first);
      await store.consume(first.tokenHash, T0); // in flight: consumed, successor not saved yet
      await store.revokeSubject('user-1');
      const successor = record({ familyId: first.familyId });
      await store.save(successor);
      expect(await store.consume(successor.tokenHash, T0 + 1)).toEqual({ status: 'invalid' });
    });
  });
}

/** Scenarios every TokenRevocationStore must pass. */
export function tokenRevocationStoreContract(make: () => Promise<TokenRevocationStore>): void {
  describe('TokenRevocationStore contract', () => {
    it('is revoked before expiresAt and not at or after it', async () => {
      const store = await make();
      await store.revoke('jti-1', T0 + 1000);
      expect(await store.isRevoked('jti-1', T0)).toBe(true);
      expect(await store.isRevoked('jti-1', T0 + 999)).toBe(true);
      expect(await store.isRevoked('jti-1', T0 + 1000)).toBe(false);
      expect(await store.isRevoked('jti-1', T0 + 5000)).toBe(false);
    });

    it('keeps fractional milliseconds', async () => {
      const store = await make();
      await store.revoke('jti-f', 1000.5);
      expect(await store.isRevoked('jti-f', 1000.4)).toBe(true);
      expect(await store.isRevoked('jti-f', 1000.7)).toBe(false);
    });

    it('does not revoke other ids', async () => {
      const store = await make();
      await store.revoke('jti-1', T0 + 1000);
      expect(await store.isRevoked('jti-2', T0)).toBe(false);
    });

    it('keeps the latest expiry when revoked twice', async () => {
      const store = await make();
      await store.revoke('jti-1', T0 + 5000);
      await store.revoke('jti-1', T0 + 1000);
      expect(await store.isRevoked('jti-1', T0 + 4000)).toBe(true);
    });

    it('rejects a non-finite expiresAt', async () => {
      const store = await make();
      await expect(store.revoke('jti-1', Number.NaN)).rejects.toThrow();
      await expect(store.revoke('jti-1', Number.POSITIVE_INFINITY)).rejects.toThrow();
    });

    it('stays revoked on a non-finite clock (fail closed)', async () => {
      const store = await make();
      await store.revoke('jti-1', T0 + 1000);
      expect(await store.isRevoked('jti-1', Number.NaN)).toBe(true);
      expect(await store.isRevoked('jti-2', Number.NaN)).toBe(false);
    });
  });
}
