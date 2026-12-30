import { createHmac, generateKeyPairSync } from 'node:crypto';
import { type KeyStore, signJwt, type SignOptions, StaticKeyStore } from '@mik3dev/auth-crypto';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { verifyForKnownAudience } from './known-audience.js';

const ISSUER = 'https://id.example';
const API = 'https://api.example';

const newStore = (key: ReturnType<typeof generateKeyPairSync>['privateKey']) =>
  StaticKeyStore.create([{ privateKey: key.export({ type: 'pkcs8', format: 'pem' }).toString() }]);

let access: KeyStore;
let id: KeyStore;
beforeAll(async () => {
  access = await newStore(generateKeyPairSync('ed25519').privateKey);
  id = await newStore(generateKeyPairSync('rsa', { modulusLength: 3072 }).privateKey);
});

const sign = async (store: KeyStore, changes: Partial<SignOptions> = {}) =>
  signJwt(
    await store.getActiveSigningKey(),
    { sub: 'u' },
    { issuer: ISSUER, audience: API, expiresIn: 60, typ: 'at+jwt', ...changes },
  );

const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');
/** The same token with another payload under the old signature. */
const withClaims = (token: string, claims: unknown): string => {
  const [header, , signature] = token.split('.');
  return [header, encode(claims), signature].join('.');
};

const isKnown = async (aud: string): Promise<boolean> => aud === API;
const verify = (token: string, known = isKnown, store = access) =>
  verifyForKnownAudience(token, store, { issuer: ISSUER, typ: 'at+jwt', isKnown: known });

describe('verifyForKnownAudience', () => {
  it('gives the claims of a token for a known audience', async () => {
    const known = vi.fn(isKnown);
    expect(await verify(await sign(access), known)).toMatchObject({ sub: 'u', aud: API });
    expect(known.mock.calls).toEqual([[API]]);
  });

  it('gives those of an ID token when it is asked for one', async () => {
    const options = { issuer: ISSUER, typ: 'JWT', isKnown } as const;
    const token = await sign(id, { typ: 'JWT' });
    expect(await verifyForKnownAudience(token, id, options)).toMatchObject({ sub: 'u' });
    expect(await verifyForKnownAudience(await sign(id), id, options)).toBeUndefined();
  });

  it('refuses an audience that is not known', async () => {
    for (const audience of ['https://other.example', `${API}/`, '']) {
      expect(await verify(await sign(access, { audience })), audience).toBeUndefined();
    }
  });

  it.each<[string, Partial<SignOptions>]>([
    ['of another issuer', { issuer: 'https://other.example' }],
    ['of another type', { typ: 'JWT' }],
    ['that has expired', { issuedAt: 1_700_000_000 }],
  ])('refuses a token %s', async (_, changes) => {
    expect(await verify(await sign(access, changes))).toBeUndefined();
  });

  it('refuses a token that we did not sign, whatever its audience says', async () => {
    const good = await sign(access);
    const claims = { iss: ISSUER, aud: API, sub: 'admin', exp: 9_999_999_999 };
    const stranger = await newStore(generateKeyPairSync('ed25519').privateKey);
    const unsigned = `${encode({ alg: 'none', typ: 'at+jwt' })}.${encode(claims)}`;
    const body = `${encode({ alg: 'HS256', typ: 'at+jwt' })}.${encode(claims)}`;
    const { publicJwk } = await access.getActiveSigningKey();
    const mac = createHmac('sha256', JSON.stringify(publicJwk)).update(body).digest('base64url');
    for (const token of [
      withClaims(good, claims),
      await sign(stranger),
      `${unsigned}.`,
      `${body}.${mac}`,
    ]) {
      expect(await verify(token)).toBeUndefined();
    }
  });

  it('refuses a token that the key line of the other kind signed', async () => {
    const lines = await Promise.all([access, id].map(store => store.getVerificationKeys()));
    // As the server's own store: it signs with one line and publishes both.
    const both: KeyStore = {
      getActiveSigningKey: () => access.getActiveSigningKey(),
      getVerificationKeys: async () => lines.flat(),
    };
    expect(await verify(await sign(access), isKnown, both)).toMatchObject({ sub: 'u' });
    expect(await verify(await sign(id), isKnown, both)).toBeUndefined();
    const idToken = async (signer: KeyStore) =>
      verifyForKnownAudience(await sign(signer, { typ: 'JWT' }), both, {
        issuer: ISSUER,
        typ: 'JWT',
        isKnown,
      });
    expect(await idToken(id)).toMatchObject({ sub: 'u' });
    expect(await idToken(access)).toBeUndefined();
  });

  it('takes one audience, as text: nothing else reaches the look-up', async () => {
    const good = await sign(access);
    const known = vi.fn(async () => true);
    const claims = [{}, { aud: [API] }, { aud: null }, { aud: '' }, { aud: 5 }, null, 5, 'text'];
    const garbage = ['', '.', '..', 'a.b.c', 'A'.repeat(43), `a.${'%'.repeat(9)}.c`];
    for (const token of [...claims.map(value => withClaims(good, value)), ...garbage]) {
      expect(await verify(token, known), token).toBeUndefined();
    }
    expect(known).not.toHaveBeenCalled();
  });

  it('fails when it cannot tell: that says nothing about the token', async () => {
    const token = await sign(access);
    const gone = new Error('database gone');
    await expect(verify(token, () => Promise.reject(gone))).rejects.toBe(gone);
    const broken: KeyStore = {
      getActiveSigningKey: () => access.getActiveSigningKey(),
      getVerificationKeys: () => Promise.reject(gone),
    };
    await expect(verify(token, isKnown, broken)).rejects.toBe(gone);
  });
});
