import type { PasswordService } from '@mik3dev/nestjs-auth/password';
import { describe, expect, it } from 'vitest';
import { MIN_PASSWORD_LENGTH, passwordProblem } from './passwords.js';

const service = (...problems: string[]) =>
  ({
    policy: { minLength: 15, maxLength: 64 },
    check: async () => ({ ok: problems.length === 0, problems }),
  }) as unknown as PasswordService;

describe('passwordProblem', () => {
  it.each([
    [[], undefined],
    [['too_short'], 'The password is too short (at least 15 characters).'],
    [
      ['too_long', 'breached'],
      'The password is too long (at most 64 characters) and appears in a known data breach.',
    ],
    [['contains_forbidden_word'], 'The password contains a word that is not allowed.'],
  ])('%j', async (problems, message) => {
    expect(await passwordProblem(service(...problems), 'x')).toBe(message);
  });

  // NIST SP 800-63B-4: the minimum for a password that is the only factor.
  it('asks for at least 15 characters', () => {
    expect(MIN_PASSWORD_LENGTH).toBe(15);
  });

  it('asks for a password when there is none', async () => {
    expect(await passwordProblem(service(), '')).toBe('Enter a password.');
  });
});
