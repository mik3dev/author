import { generateKeyPairSync } from 'node:crypto';
import {
  importKey,
  type KeyInput,
  type KeyStore,
  keyStoreResolver,
  signJwt,
  StaticKeyStore,
  TokenError,
  verifyJwt,
  type VerifyOptions,
} from '@mik3dev/auth-crypto';
import {
  checkPassword,
  createPasswordHasher,
  generatePassphrase,
  type PasswordHasherOptions,
} from '@mik3dev/auth-password';
import {
  AuthenticationClientModule,
  AuthenticationModule,
  AuthenticationService,
  type AuthModuleOptions,
  MemoryRefreshTokenStore,
} from '@mik3dev/nestjs-auth';
import { PasswordModule, PasswordService } from '@mik3dev/nestjs-auth/password';
import {
  Controller,
  type DynamicModule,
  Get,
  type INestApplication,
  type INestApplicationContext,
  Module,
} from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, expectTypeOf, it, vi } from 'vitest';

// Each test pins what the installed version does. One that turns red after an upgrade means the
// workaround marked GAP(Gn) can go (docs/library-gaps.md).

const pem = (key: ReturnType<typeof generateKeyPairSync>['privateKey']): string =>
  key.export({ type: 'pkcs8', format: 'pem' }).toString();
const ed25519Pem = (): string => pem(generateKeyPairSync('ed25519').privateKey);

const claimsOf = (token: string): Record<string, unknown> =>
  JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString('utf8'));

const AUDIENCE = 'https://api.example';

describe('library gaps', () => {
  it('G5: a key store refuses an Ed25519 and an RS256 active key together', async () => {
    const rsaPem = pem(generateKeyPairSync('rsa', { modulusLength: 3072 }).privateKey);
    await expect(
      StaticKeyStore.create([{ privateKey: ed25519Pem() }, { privateKey: rsaPem }]),
    ).rejects.toThrow('exactly one active key is required, found 2');
  });

  it('G8: verifyJwt takes a single audience', async () => {
    // Checked by `pnpm typecheck`, not by this run: with a list, the compiler stops here.
    expectTypeOf<VerifyOptions['audience']>().toEqualTypeOf<string>();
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

  it('G18: verifyJwt without an audience or an issuer accepts any', async () => {
    const store = await StaticKeyStore.create([{ privateKey: ed25519Pem() }]);
    const token = await signJwt(
      await store.getActiveSigningKey(),
      { sub: 'u' },
      { issuer: 'https://evil.example', audience: 'https://other.example', expiresIn: 60 },
    );
    const missing = undefined as unknown as string; // a cast, or a setting that is not there
    const verify = (issuer: string, audience: string) =>
      verifyJwt(token, keyStoreResolver(store), { issuer, audience, algorithms: ['Ed25519'] });
    await expect(verify('https://issuer.example', AUDIENCE)).rejects.toThrow('Invalid token');
    await expect(verify('https://evil.example', missing)).resolves.toHaveProperty('sub', 'u');
    await expect(verify(missing, 'https://other.example')).resolves.toHaveProperty('sub', 'u');
  });

  it('G19: a key store that fails looks like a bad token, but for the name of the cause', async () => {
    const store = await StaticKeyStore.create([{ privateKey: ed25519Pem() }]);
    const token = await signJwt(
      await store.getActiveSigningKey(),
      { sub: 'u' },
      { issuer: 'https://issuer.example', audience: AUDIENCE, expiresIn: 60 },
    );
    const failure = (sent: string, keys: Pick<KeyStore, 'getVerificationKeys'>) =>
      verifyJwt(sent, keyStoreResolver(keys as KeyStore), {
        issuer: 'https://issuer.example',
        audience: AUDIENCE,
        algorithms: ['Ed25519'],
      }).catch((error: unknown) => error);
    const outage = await failure(token, {
      getVerificationKeys: () => Promise.reject(new Error('database gone')),
    });
    const forged = await failure(`${token.slice(0, -8)}AAAAAAAA`, store);
    for (const error of [outage, forged]) {
      expect(error).toBeInstanceOf(TokenError);
      expect(error).toHaveProperty('message', 'Invalid token');
    }
    expect(outage).toHaveProperty('cause', { name: 'KeyResolutionError' });
    expect(forged).not.toHaveProperty('cause.name', 'KeyResolutionError');
  });

  it('G21: a passphrase of 8 words can be refused by the default policy', async () => {
    // With the library's list of 7776 words, 8 words and 7 separators are over 64 characters with
    // probability 0.370. None of 100 is: 0.630^100, below 1e-20.
    const made = Array.from({ length: 100 }, () => generatePassphrase({ words: 8 }));
    const long = made.find(passphrase => passphrase.length > 64);
    expect(long).toBeDefined();
    expect(await checkPassword(long!)).toEqual({ ok: false, problems: ['too_long'] });
  });

  it('G22: nothing public says what the limits of the password policy are', async () => {
    const app = await NestFactory.createApplicationContext(PasswordModule.register(), {
      logger: false,
    });
    try {
      const passwords = app.get(PasswordService);
      // The service keeps the policy private: no property, and only these methods.
      expect(Object.keys(passwords)).toEqual([]);
      expect(Object.getOwnPropertyNames(PasswordService.prototype).sort()).toEqual([
        'check',
        'constructor',
        'generatePassphrase',
        'generatePassword',
        'hash',
        'needsRehash',
        'verify',
        'verifyAndRehash',
        'verifyDummy',
      ]);
      // A refusal names the problem, not the limit.
      expect(await passwords.check('short')).toEqual({ ok: false, problems: ['too_short'] });
      // Neither entry point exports anything that could tell them: no constant, no function.
      expect(Object.keys(await import('@mik3dev/auth-password')).sort()).toEqual([
        'checkPassword',
        'createPasswordHasher',
        'generatePassphrase',
        'generatePassword',
        'hibpBreachChecker',
      ]);
      expect(Object.keys(await import('@mik3dev/nestjs-auth/password')).sort()).toEqual([
        'PasswordModule',
        'PasswordService',
      ]);
    } finally {
      await app.close();
    }
  });

  it('G23: the queue of password hashes has no limit', async () => {
    const hasher = createPasswordHasher({ maxConcurrency: 1 });
    // One runs and 59 wait. None is refused, and nothing tells how many there are.
    const all = await Promise.all(Array.from({ length: 60 }, () => hasher.verifyDummy('x')));
    expect(all).toEqual(Array.from({ length: 60 }, () => false));
    expect(Object.keys(hasher).sort()).toEqual(['hash', 'needsRehash', 'verify', 'verifyDummy']);
    // Checked by `pnpm typecheck`, not by this run: no option sets one.
    expectTypeOf<keyof PasswordHasherOptions>().toEqualTypeOf<
      | 'memoryKiB'
      | 'passes'
      | 'parallelism'
      | 'peppers'
      | 'allowUnpepperedHashes'
      | 'maxConcurrency'
      | 'maxStoredMemoryKiB'
      | 'maxStoredPasses'
    >();
  });
});

@Controller()
class ProtectedController {
  @Get('protected')
  read(): string {
    return 'ok';
  }
}

describe('library gaps over HTTP', () => {
  let app: INestApplication | undefined;
  afterEach(() => app?.close());

  /** An app of the library's module and one route, with nothing of ours. */
  async function serve(imports: DynamicModule[]): Promise<INestApplication> {
    @Module({ imports, controllers: [ProtectedController] })
    class TestModule {}
    app = await NestFactory.create(TestModule, { logger: false });
    return app.init();
  }

  const issuer = 'https://issuer.example';
  const sessions = { accessTokenExpiresIn: 300, refreshTokenExpiresIn: 3600 };

  it.each<[string, () => DynamicModule]>([
    [
      'AuthenticationClientModule',
      () => {
        const { publicKey } = generateKeyPairSync('ed25519');
        const key = publicKey.export({ type: 'spki', format: 'pem' }).toString();
        return AuthenticationClientModule.register({
          keys: [{ publicKey: key }],
          issuer,
          audience: AUDIENCE,
        });
      },
    ],
    [
      'AuthenticationModule',
      () =>
        AuthenticationModule.register({
          keys: [{ privateKey: ed25519Pem() }],
          issuer,
          audience: AUDIENCE,
          ...sessions,
          refreshTokenStore: new MemoryRefreshTokenStore(),
        }),
    ],
  ])('G1: the 401 of the guard of %s has no WWW-Authenticate', async (_, module) => {
    const server = (await serve([module()])).getHttpServer();
    const none = await request(server).get('/protected').expect(401);
    const bad = await request(server).get('/protected').auth('nonsense', { type: 'bearer' });
    expect(bad.status).toBe(401);
    for (const res of [none, bad]) expect(res.headers).not.toHaveProperty('www-authenticate');
  });

  it('G20: the 500 of the JWKS route says that caches may keep it', async () => {
    const keyStore = await StaticKeyStore.create([{ privateKey: ed25519Pem() }]);
    const module = AuthenticationModule.register({
      keyStore,
      issuer,
      audience: AUDIENCE,
      ...sessions,
      refreshTokenStore: new MemoryRefreshTokenStore(),
    });
    const server = (await serve([module])).getHttpServer();
    vi.spyOn(keyStore, 'getVerificationKeys').mockRejectedValue(new Error('database gone'));
    const res = await request(server).get('/.well-known/jwks.json').expect(500);
    expect(res.headers['cache-control']).toBe('public, max-age=300');
  });
});

describe('library gaps in sessions', () => {
  const store = new MemoryRefreshTokenStore();
  const onAuthEvent = vi.fn();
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
    // `onAuthEvent` is designed but not published: today it is ignored (G12).
    const module = AuthenticationModule.register({ ...options, ...{ onAuthEvent } });
    context = await NestFactory.createApplicationContext(module, { logger: false });
    auth = context.get(AuthenticationService);
  });
  afterAll(() => context.close());

  it('G2: issueSession cannot choose the audience', async () => {
    const wanted = 'https://other.example';
    const options = { amr: ['pwd'], audience: wanted, claims: { aud: wanted } };
    const { accessToken } = await auth.issueSession('u', options);
    expect(claimsOf(accessToken).aud).toBe(AUDIENCE);
  });

  it('G3: refreshSession consumes a token without knowing who presents it', async () => {
    const { refreshToken } = await auth.issueSession('u', {
      amr: ['pwd'],
      claims: { client_id: 'app' },
    });
    const args = [refreshToken, { claims: { client_id: 'other' }, clientId: 'other' }];
    const { accessToken } = await auth.refreshSession(...(args as unknown as [string]));
    expect(claimsOf(accessToken).client_id).toBe('app');
    await expect(auth.refreshSession(refreshToken)).rejects.toThrow('Unauthorized'); // used up
  });

  it('G4: an at+jwt has no client_id unless it is passed as a claim', async () => {
    const without = await auth.issueSession('u', { amr: ['pwd'] });
    expect(claimsOf(without.accessToken)).not.toHaveProperty('client_id');
    const passed = await auth.issueSession('u', { amr: ['pwd'], claims: { client_id: 'app' } });
    expect(claimsOf(passed.accessToken).client_id).toBe('app');
  });

  it('G6: issueSession returns neither family id nor jti', async () => {
    expect(Object.keys(await auth.issueSession('u', { amr: ['pwd'] })).sort()).toEqual([
      'accessToken',
      'expiresIn',
      'refreshExpiresIn',
      'refreshToken',
      'tokenType',
    ]);
  });

  it('G7: issueSession always stores a refresh token and refuses an empty amr', async () => {
    const save = vi.spyOn(store, 'save');
    const options = { amr: ['pwd'], refreshToken: false };
    expect(await auth.issueSession('u', options)).toHaveProperty('refreshToken');
    expect(save).toHaveBeenCalledOnce();
    save.mockRestore();
    await expect(auth.issueSession('u', { amr: [] })).rejects.toThrow('invalid amr');
  });

  it('G12: reuse gives the app the same 401 as an unknown token, with no other signal', async () => {
    const failure = async (token: string) => {
      const error: unknown = await auth.refreshSession(token).catch((reason: unknown) => reason);
      const { name, message, cause } = error as Error;
      return { name, message, cause, fields: { ...(error as object) } };
    };
    const { refreshToken } = await auth.issueSession('u', { amr: ['pwd'] });
    await auth.refreshSession(refreshToken);
    const reused = await failure(refreshToken);
    expect(reused).toMatchObject({ name: 'UnauthorizedException', message: 'Unauthorized' });
    expect(reused).toEqual(await failure('A'.repeat(43)));
    expect(onAuthEvent).not.toHaveBeenCalled();
  });

  it('G16: revokeAllSessions takes no session or client to choose by, and no transaction', async () => {
    const revokeSubject = vi.spyOn(store, 'revokeSubject');
    const open = (sid: string) => auth.issueSession('u16', { amr: ['pwd'], claims: { sid } });
    const [one, two] = [await open('one'), await open('two')];
    const args = ['u16', { claims: { sid: 'one' }, transaction: {} }] as unknown as [string];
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

  it('G24: a used token that comes back after it expired ends nothing', async () => {
    const revokeFamily = vi.spyOn(store, 'revokeFamily');
    const start = Date.now();
    const at = (minutes: number) =>
      vi.useFakeTimers({ toFake: ['Date'], now: start + minutes * 60_000 });
    try {
      const { refreshToken: stolen } = await auth.issueSession('u24', { amr: ['pwd'] });
      at(30);
      const { refreshToken: next } = await auth.refreshSession(stolen);
      at(61); // it was good for 60
      await expect(auth.refreshSession(stolen)).rejects.toThrow('Unauthorized');
      expect(revokeFamily).not.toHaveBeenCalled();
      await expect(auth.refreshSession(next)).resolves.toHaveProperty('refreshToken');
    } finally {
      vi.useRealTimers();
      revokeFamily.mockRestore();
    }
  });
});
