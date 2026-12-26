import type { PasswordProblem, PasswordService } from '@mik3dev/nestjs-auth/password';

// The numbers are the library's default policy, which the server does not override.
const PROBLEMS: Record<PasswordProblem, string> = {
  too_short: 'is too short (at least 8 characters)',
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
