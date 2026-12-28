import type { PasswordProblem, PasswordService } from '@mik3dev/nestjs-auth/password';

// NIST SP 800-63B-4 for a password that is the only factor. New passwords only: a stored one still
// signs in. The hint of views/setup.hbs and views/change-password.hbs says it too (tests hold them).
export const MIN_PASSWORD_LENGTH = 15;

// GAP(G22): the library's default maximum cannot be read, so 64 is written here and in the hints.
const PROBLEMS: Record<PasswordProblem, string> = {
  too_short: `is too short (at least ${MIN_PASSWORD_LENGTH} characters)`,
  too_long: 'is too long (at most 64 characters)',
  contains_forbidden_word: 'contains a word that is not allowed',
  breached: 'appears in a known data breach',
};

/** Why the password cannot be used, as a sentence for the person who typed it. */
export async function passwordProblem(
  passwords: PasswordService,
  password: string,
): Promise<string | undefined> {
  if (password === '') return 'Enter a password.';
  const { problems } = await passwords.check(password);
  if (problems.length === 0) return undefined;
  return `The password ${problems.map(problem => PROBLEMS[problem]).join(' and ')}.`;
}
