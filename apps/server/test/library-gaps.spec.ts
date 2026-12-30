import { generateKeyPairSync } from 'node:crypto';
import {
  importKey,
  type KeyInput,
  keyStoreResolver,
  signJwt,
  StaticKeyStore,
  verifyJwt,
  type VerifyOptions,
} from '@mik3dev/auth-crypto';
import {
  AuthenticationClientModule,
  AuthenticationModule,
  AuthenticationService,
  type AuthModuleOptions,
  MemoryRefreshTokenStore,
} from '@mik3dev/nestjs-auth';
import type { INestApplicationContext } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { afterAll, beforeAll, describe, expect, expectTypeOf, it, vi } from 'vitest';

// Each test pins a gap that the installed version still has. One that turns red after an upgrade
// means that the workaround marked GAP(Gn) can go, and the test with it (docs/library-gaps.md).

const pem = (key: ReturnType<typeof generateKeyPairSync>['privateKey']): string =>
  key.export({ type: 'pkcs8', format: 'pem' }).toString();
const ed25519Pem = (): string => pem(generateKeyPairSync('ed25519').privateKey);

const AUDIENCE = 'https://api.example';

describe('library gaps', () => {
  it('G5: a key store refuses an Ed25519 and an RS256 active key together', async () => {
    const rsaPem = pem(generateKeyPairSync('rsa', { modulusLength: 3072 }).privateKey);
    await expect(
      StaticKeyStore.create([{ privateKey: ed25519Pem() }, { privateKey: rsaPem }]),
    ).rejects.toThrow('exactly one active key is required, found 2');
  });

  it('G8: verifyJwt wants to know the audiences, and a guard takes only one', async () => {
    // Checked by `pnpm typecheck`, not by this run: with a function, the compiler stops here.
    expectTypeOf<VerifyOptions['audience']>().toEqualTypeOf<string | readonly string[]>();
    const store = await StaticKeyStore.create([{ privateKey: ed25519Pem() }]);
    const token = await signJwt(
      await store.getActiveSigningKey(),
      { sub: 'u' },
      { issuer: 'https://issuer.example', audience: 'https://other.example', expiresIn: 60 },
    );
    const expected = { issuer: 'https://issuer.example', algorithms: ['Ed25519'] } as const;
    const verify = (audience: string) =>
      verifyJwt(token, keyStoreResolver(store), { ...expected, audience });
    await expect(verify(AUDIENCE)).rejects.toThrow('Invalid token');
    await expect(verify('https://other.example')).resolves.toHaveProperty('sub', 'u');
    // The guards check their options when they start.
    const guard = { jwksUrl: 'https://issuer.example/jwks', issuer: 'https://issuer.example' };
    const list = [AUDIENCE, 'https://other.example'] as unknown as string;
    expect(() => AuthenticationClientModule.register({ ...guard, audience: list })).toThrow(
      'audience must be a non-empty string',
    );
  });

  it('G25: the library does not export how it marks a public route', async () => {
    const names = Object.keys(await import('@mik3dev/nestjs-auth'));
    expect(names).toContain('Public');
    expect(names.filter(name => /public/i.test(name))).toEqual(['Public', 'toPublicJwks']);
  });

  it('G9: the library exports no CSRF check for forms', async () => {
    expect(Object.keys(await import('@mik3dev/nestjs-auth'))).not.toContain('passesCsrf');
  });

  it('G14: importKey takes no bytes, which could be zeroed', async () => {
    // Checked by `pnpm typecheck`, not by this run.
    expectTypeOf<NonNullable<KeyInput['privateKey']>>().toEqualTypeOf<string>();
    const text = ed25519Pem();
    await expect(importKey({ privateKey: text })).resolves.toHaveProperty('kid');
    const bytes = Buffer.from(text) as unknown as string;
    await expect(importKey({ privateKey: bytes })).rejects.toThrow(
      'privateKey must be a non-empty PEM or JWK JSON string',
    );
  });
});

describe('library gaps in sessions', () => {
  const store = new MemoryRefreshTokenStore();
  let context: INestApplicationContext;
  let auth: AuthenticationService;
  beforeAll(async () => {
    const options: AuthModuleOptions = {
      keys: [{ privateKey: ed25519Pem() }],
      issuer: 'https://issuer.example',
      audience: AUDIENCE,
      accessTokenExpiresIn: 300,
      refreshTokenExpiresIn: 3600,
      refreshTokenStore: store,
      globalGuard: false,
    };
    const module = AuthenticationModule.register(options);
    context = await NestFactory.createApplicationContext(module, { logger: false });
    auth = context.get(AuthenticationService);
  });
  afterAll(() => context.close());

  it('G16: revokeAllSessions takes no session or client to choose by, and no transaction', async () => {
    const revokeSubject = vi.spyOn(store, 'revokeSubject');
    const open = (sid: string) => auth.issueSession('u16', { amr: ['pwd'], loginId: sid });
    const [one, two] = [await open('one'), await open('two')];
    const args = ['u16', { loginId: 'one', transaction: {} }] as unknown as [string];
    await auth.revokeAllSessions(...args);
    expect(revokeSubject.mock.calls).toEqual([['u16']]);
    for (const { refreshToken } of [one, two]) {
      await expect(auth.refreshSession(refreshToken)).rejects.toThrow('Unauthorized');
    }
  });

  it('G17: a refresh that cannot store its new token has used the old one, and the retry is a replay', async () => {
    const revokeFamily = vi.spyOn(store, 'revokeFamily');
    const { refreshToken } = await auth.issueSession('u17', { amr: ['pwd'] });
    const save = vi.spyOn(store, 'save').mockRejectedValueOnce(new Error('store gone'));
    await expect(auth.refreshSession(refreshToken)).rejects.toThrow('store gone');
    expect(revokeFamily).not.toHaveBeenCalled();
    await expect(auth.refreshSession(refreshToken)).rejects.toThrow('Unauthorized');
    expect(revokeFamily).toHaveBeenCalledOnce(); // what the library does with a replay
    save.mockRestore();
    revokeFamily.mockRestore();
  });
});
