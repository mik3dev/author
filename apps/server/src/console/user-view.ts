import { formField } from '../http/params.js';
import { parseName } from '../users/parse-name.js';
import { parseEmail, temporaryPasswordExpired, type User } from '../users/users.repository.js';
import { timeView } from './page.js';

/** What the inputs of the user form hold. */
export interface UserForm {
  name: string;
  email: string;
}
export type UserErrors = Partial<UserForm>;

export const EMPTY_USER: UserForm = { name: '', email: '' };
export const EMAIL_IN_USE: UserErrors = { email: 'Another user has this email.' };
/** A form sent twice gets here too, after it did create the user. */
export const EMAIL_IN_USE_LEAD = 'The user may already be in the list.';

/** What was typed, to put it back in a form that was refused. */
export const typedUser = (body: object): UserForm => ({
  name: formField(body, 'name') ?? '',
  email: formField(body, 'email') ?? '',
});

export function parseUser(
  typed: UserForm,
): { ok: true; value: UserForm } | { ok: false; errors: UserErrors } {
  const name = parseName(typed.name);
  const email = parseEmail(typed.email);
  if (name !== undefined && email !== undefined) return { ok: true, value: { name, email } };
  return {
    ok: false,
    errors: {
      ...(name === undefined && { name: 'Enter a name of up to 100 characters.' }),
      ...(email === undefined && { email: 'Enter an email address.' }),
    },
  };
}

const LABELS: Record<keyof UserForm, string> = { name: 'Name', email: 'Email' };

/** The wrong fields, for the summary above the form. */
export const userProblems = (errors: UserErrors) =>
  (Object.keys(errors) as (keyof UserForm)[]).map(field => ({ field, label: LABELS[field] }));

function roleOf({ isAdmin, isAuditor }: User): string {
  if (isAdmin) return isAuditor ? 'Administrator, auditor' : 'Administrator';
  return isAuditor ? 'Auditor' : 'User';
}

/** Without the password hash: no template needs it. */
export const userView = (user: User) => {
  const { id, name, email, isAdmin, isAuditor, disabled, mustChangePassword, createdAt } = user;
  const created = timeView(createdAt);
  const expired = temporaryPasswordExpired(user);
  const until = user.temporaryUntil === null ? undefined : timeView(new Date(user.temporaryUntil));
  return {
    ...{ id, name, email, isAdmin, isAuditor, disabled, mustChangePassword },
    ...{ role: roleOf(user), expired, until, created },
  };
};
