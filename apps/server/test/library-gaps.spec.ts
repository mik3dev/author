import { generateKeyPairSync } from 'node:crypto';
import {
  AuthenticationClientModule,
  AuthenticationModule,
  AuthenticationService,
  type AuthModuleOptions,
  MemoryRefreshTokenStore,
} from '@mik3dev/nestjs-auth';
import type { INestApplicationContext } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

// Each test pins a gap that the installed version still has. One that turns red after an upgrade
// means that the gap may be closed: then its test goes, with the workaround marked GAP(Gn) if there
// is one (docs/library-gaps.md).

const pem = (key: ReturnType<typeof generateKeyPairSync>['privateKey']): string =>
  key.export({ type: 'pkcs8', format: 'pem' }).toString();
const ed25519Pem = (): string => pem(generateKeyPairSync('ed25519').privateKey);

const AUDIENCE = 'https://api.example';

describe('library gaps', () => {
  it('G8: the Nest modules take only one audience', () => {
    // The guards check their options when they start.
    const guard = { jwksUrl: 'https://issuer.example/jwks', issuer: 'https://issuer.example' };
    const list = [AUDIENCE, 'https://other.example'] as unknown as string;
    expect(() => AuthenticationClientModule.register({ ...guard, audience: list })).toThrow(
      'audience must be a non-empty string',
    );
    expect(() =>
      AuthenticationClientModule.register({ ...guard, audience: AUDIENCE }),
    ).not.toThrow();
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
