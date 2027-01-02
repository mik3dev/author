import { LABELS, TYPES } from '../console/app-view.js';
import type { AuditRow } from './audit.reader.js';
import type { Action } from './audit-event.js';

const ACTION_LABELS: Record<Action, string> = {
  'setup.completed': 'Set up the server',
  'user.create': 'Created a user',
  'user.disable': 'Disabled a user',
  'user.enable': 'Enabled a user',
  'user.reset-password': 'Reset a password',
  'user.end-sessions': 'Closed the sessions of a user',
  'user.grant-admin': 'Made somebody an administrator',
  'user.revoke-admin': 'Removed an administrator',
  'user.grant-auditor': 'Made somebody an auditor',
  'user.revoke-auditor': 'Removed an auditor',
  'app.create': 'Created an app',
  'app.update': 'Changed an app',
  'app.delete': 'Deleted an app',
  'app.secret': 'Made a new client secret',
  'app.enable': 'Enabled an app',
  'app.disable': 'Disabled an app',
  'keys.rotated': 'Rotated the signing keys',
  'audit.exported': 'Exported events',
  'login.succeeded': 'Signed in',
  'app.sign-in': 'Signed in to an app',
  'password.changed': 'Chose a new password',
  logout: 'Signed out',
  'login.failed': 'Sign-in failed',
  'refresh.reused': 'Refresh token used twice',
  'code.replayed': 'Sign-in code used twice',
  'console.refused': 'Refused a page of the console',
  'login.failures-skipped': 'Too many failed sign-ins: some of this hour are only in the log',
};

const RESULTS: Partial<Record<string, string>> = {
  unknown_user: 'Unknown account',
  wrong_password: 'Wrong password',
  disabled: 'Disabled account',
  temporary_expired: 'Temporary password expired',
  account_changed: 'Account changed meanwhile',
  throttled: 'Too many attempts',
  busy: 'Server busy',
  reused: 'Used twice',
  replayed: 'Used twice',
  not_allowed: 'No access',
  too_many: 'Not stored',
};

const find = <T>(table: Partial<Record<string, T>>, word: string): T | undefined =>
  Object.hasOwn(table, word) ? table[word] : undefined;

/** The word itself when the code does not know it: another version may have written the event. */
const textOf = (texts: Partial<Record<string, string>>, word: string): string =>
  find(texts, word) ?? word;

/** What was done, or what somebody tried. */
export const labelOf = (action: Action): string => textOf(ACTION_LABELS, action);

/** How it went. */
export const resultOf = ({ reason }: AuditRow): string =>
  reason === undefined ? 'OK' : textOf(RESULTS, reason);

/** What the other details mean, when they are true. */
const DETAILS = {
  unchanged: 'Nothing changed',
  replaced: 'Somebody else signed in on that browser',
  temporary: 'With a temporary password',
  afterPasswordChange: 'After choosing a new password',
};

/** The button was pressed, and everything was so already. */
const isUnchanged = ({ action, details }: AuditRow): boolean =>
  details?.unchanged === true ||
  (action === 'app.update' && JSON.stringify(details?.changes) === '{}');

function linesOfDetails(row: AuditRow): string[] {
  const details: Record<string, unknown> = { ...row.details, unchanged: isUnchanged(row) };
  return Object.entries(DETAILS)
    .filter(([name]) => details[name] === true)
    .map(([, line]) => line);
}

/** Whom it is about, unless they did it, what it changed, and how. */
export function linesOf(row: AuditRow): string[] {
  const { userId, actorId, details } = row;
  const about = userId === undefined || userId === actorId ? [] : [`of ${subjectOf(row)}`];
  const changes = changesOf(details?.changes).flatMap(linesOfField);
  return [...about, ...changes, ...linesOfDetails(row)];
}

/** In the order of the form: a `jsonb` has one of its own. What the code does not know goes last. */
function changesOf(changes: unknown): [string, unknown][] {
  const entries = Object.entries(changes ?? {});
  const known = Object.keys(LABELS).flatMap(field => entries.filter(([name]) => name === field));
  return [...known, ...entries.filter(([name]) => !Object.hasOwn(LABELS, name))];
}

/** With the email, because names can repeat. */
function subjectOf({ userId, userName, userEmail }: AuditRow): string {
  if (userName === undefined) return `an unknown user (${userId})`;
  return userEmail === undefined ? userName : `${userName} (${userEmail})`;
}

const listOf = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

/** A field that had nothing and has nothing has no line: a new app has many of those. */
function linesOfField([field, change]: [string, unknown]): string[] {
  if (typeof change !== 'object' || change === null) return [];
  const { before, after } = change as { before?: unknown; after?: unknown };
  const label = textOf(LABELS, field);
  if (Array.isArray(before) || Array.isArray(after)) {
    return changesOfList(listOf(before), listOf(after)).map(text => `${label}: ${text}`);
  }
  const values = [before, after].filter(value => value !== undefined);
  if (values.every(value => value === null)) return [];
  return [`${label}: ${values.map(value => valueText(field, value)).join(' → ')}`];
}

function changesOfList(before: unknown[], after: unknown[]): string[] {
  const added = after.filter(item => !before.includes(item));
  const removed = before.filter(item => !after.includes(item));
  if (added.length + removed.length === 0 && after.length > 0) return ['in another order'];
  return [
    ...added.map(item => `added ${valueText('', item)}`),
    ...removed.map(item => `removed ${valueText('', item)}`),
  ];
}

/** In the words of the page of the app. */
function valueText(field: string, value: unknown): string {
  if (value === null) return 'None';
  if (typeof value === 'boolean') return value ? 'Yes' : 'No';
  if (typeof value !== 'string') return JSON.stringify(value);
  return (field === 'type' ? find(TYPES, value)?.label : undefined) ?? value;
}

type DoneBy = (who: string, you: string) => string;

/** What was done to somebody, in their own activity: `who` did it to `you`. */
const DONE_TO_YOU: Record<Extract<Action, `user.${string}`>, DoneBy> = {
  'user.create': who => `${who} created your account`,
  'user.disable': who => `${who} disabled your account`,
  'user.enable': who => `${who} enabled your account`,
  'user.reset-password': who => `${who} reset your password`,
  'user.end-sessions': who => `${who} closed your sessions`,
  'user.grant-admin': (who, you) => `${who} made ${you} an administrator`,
  'user.revoke-admin': (who, you) => `${who} removed ${you} as an administrator`,
  'user.grant-auditor': (who, you) => `${who} made ${you} an auditor`,
  'user.revoke-auditor': (who, you) => `${who} removed ${you} as an auditor`,
};

const appOf = ({ appName, clientId }: AuditRow): string => appName ?? clientId ?? 'an app';

/** The rest of what can be about somebody. */
const YOURS: Partial<Record<Action, (row: AuditRow) => string>> = {
  'setup.completed': () => 'You set up this server',
  'audit.exported': () => 'You exported your activity',
  'app.sign-in': row => `Signed in to ${appOf(row)}`,
  'password.changed': () => 'You chose a new password',
  logout: ({ actorId, details }) => {
    if (details?.replaced === true) return 'Signed out: somebody else signed in on that browser';
    // Without an actor nobody was signed in any more, and it may not have been them.
    return actorId === undefined ? 'Signed out of a session that had expired' : 'Signed out';
  },
  'login.failed': ({ reason = '' }) =>
    `Failed sign-in: ${find(RESULTS, reason)?.toLowerCase() ?? reason}`,
  'refresh.reused': row => `A refresh token for ${appOf(row)} was used twice`,
  'code.replayed': row => `A sign-in code for ${appOf(row)} was used twice`,
  'console.refused': () => 'You were refused a page of the console',
};

export const BY_HAND = 'Somebody with access to the database';

/** Whether it comes from the commands of the README: the server always says who changed a user. */
export const isByHand = ({ action, actorId }: AuditRow): boolean =>
  actorId === undefined && Object.hasOwn(DONE_TO_YOU, action);

/** Who did it, for whom it was done to. */
function doerOf({ actorId, userId }: AuditRow): [who: string, you: string] {
  if (actorId === undefined) return [BY_HAND, 'you'];
  return actorId === userId ? ['You', 'yourself'] : ['An administrator', 'you'];
}

/** The same event in the activity of the user it is about. */
export function ownSentenceOf(row: AuditRow): string {
  const { action } = row;
  const done = find(DONE_TO_YOU, action)?.(...doerOf(row));
  const sentence = done ?? find(YOURS, action)?.(row) ?? labelOf(action);
  return isUnchanged(row) ? `${sentence} (nothing changed)` : sentence;
}
