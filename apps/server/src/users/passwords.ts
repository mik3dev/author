import type { PasswordProblem, PasswordService } from '@mik3dev/nestjs-auth/password';

// NIST SP 800-63B-4 for a password that is the only factor. New passwords only: a stored one still
// signs in. It is also the default of the library: said here because this server depends on it.
export const MIN_PASSWORD_LENGTH = 15;

const textsOf = ({ policy }: PasswordService): Record<PasswordProblem, string> => ({
  too_short: `is too short (at least ${policy.minLength} characters)`,
  too_long: `is too long (at most ${policy.maxLength} characters)`,
  contains_forbidden_word: 'contains a word that is not allowed',
  breached: 'appears in a known data breach',
});

/** Why the password cannot be used, as a sentence for the person who typed it. */
export async function passwordProblem(
  passwords: PasswordService,
  password: string,
): Promise<string | undefined> {
  if (password === '') return 'Enter a password.';
  const { problems } = await passwords.check(password);
  if (problems.length === 0) return undefined;
  const texts = textsOf(passwords);
  return `The password ${problems.map(problem => texts[problem]).join(' and ')}.`;
}
