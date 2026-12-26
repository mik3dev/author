import { generateKeyPairSync } from 'node:crypto';
import { StaticKeyStore } from '@mik3dev/auth-crypto';
import { describe, expect, it } from 'vitest';

// Each test pins what the library does today. One that turns red after an upgrade means the
// workaround marked GAP(Gn) can go (docs/library-gaps.md).

const pem = (key: ReturnType<typeof generateKeyPairSync>['privateKey']): string =>
  key.export({ type: 'pkcs8', format: 'pem' }).toString();

describe('library gaps', () => {
  it('G5: a key store refuses an Ed25519 and an RS256 active key together', async () => {
    const ed25519Pem = pem(generateKeyPairSync('ed25519').privateKey);
    const rsaPem = pem(generateKeyPairSync('rsa', { modulusLength: 3072 }).privateKey);
    await expect(
      StaticKeyStore.create([{ privateKey: ed25519Pem }, { privateKey: rsaPem }]),
    ).rejects.toThrow('exactly one active key is required, found 2');
  });

  it('G9: the library exports no CSRF check for forms', async () => {
    expect(Object.keys(await import('@mik3dev/nestjs-auth'))).not.toContain('passesCsrf');
  });
});
