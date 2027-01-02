import type { AppRecord } from '../apps/apps.repository.js';
import type { AuditRow } from '../audit/audit.reader.js';
import { ACTIONS, ASKED_ON_TOKEN } from '../audit/audit-event.js';
import { type FilterForm, typedOf } from '../audit/audit-filter.js';
import { BY_HAND, isByHand, labelOf, linesOf, resultOf } from '../audit/sentences.js';
import type { User } from '../users/users.repository.js';
import { secondsView } from './page.js';

export const AUDIT = '/console/audit';

/** An app that is not there: an id alone does not say whether it ever was. */
const NO_APP = 'Deleted or unknown app';

const LABELS: Record<keyof FilterForm, string> = {
  user: 'User',
  app: 'App',
  action: 'Action',
  from: 'From (UTC)',
  to: 'To (UTC)',
};

/** All there are, for the lists of the form and for the names in the events. */
interface Existing {
  users: User[];
  apps: AppRecord[];
}

/** The address of a search. Without the fields that are empty. */
export function searchPath(params: Partial<FilterForm> & { before?: string }): string {
  const entries = Object.entries(params).filter(([, value]) => value !== '');
  return `${AUDIT}?${new URLSearchParams(entries).toString()}`;
}

/** The wrong fields, for the summary above the form. */
export const filterProblems = (errors: Partial<FilterForm>) =>
  (Object.keys(errors) as (keyof FilterForm)[]).map(field => ({ field, label: LABELS[field] }));

interface Choice {
  value: string;
  label: string;
}

const userChoice = ({ id, name, email }: User): Choice => ({
  value: id,
  label: `${name} (${email})`,
});
const appChoice = ({ clientId, name }: AppRecord): Choice => ({
  value: clientId,
  label: `${name} (${clientId})`,
});
const ACTION_CHOICES = ACTIONS.map((action): Choice => ({
  value: action,
  label: labelOf(action),
}));

/**
 * An id that is not in the list is searched for all the same, so it gets a line of its own there: the
 * form must not say "All apps" above the events of one.
 */
function withMissing(choices: Choice[], value: string, missing: string): Choice[] {
  if (value === '' || choices.some(one => one.value === value)) return choices;
  return [{ value, label: `${missing} (${value})` }, ...choices];
}

/** The form, with what was typed. */
export function filterView(
  typed: FilterForm,
  errors: Partial<FilterForm>,
  { users, apps }: Existing,
) {
  const field = (name: keyof FilterForm) => ({
    ...{ name, label: LABELS[name], value: typed[name], error: errors[name] },
  });
  const list = (name: 'user' | 'app' | 'action', all: string, choices: Choice[]) => ({
    ...field(name),
    all,
    choices: choices.map(one => ({ ...one, selected: one.value === typed[name] })),
  });
  // A date input is empty for a date that does not exist, and the next search would go without it.
  const day = (name: 'from' | 'to') => ({
    ...field(name),
    type: errors[name] === undefined ? 'date' : 'text',
  });
  const user = errors.user === undefined ? typed.user : '';
  const app = errors.app === undefined ? typed.app : '';
  return {
    lists: [
      list('user', 'Everybody', withMissing(users.map(userChoice), user, 'Unknown user')),
      list('app', 'All apps', withMissing(apps.map(appChoice), app, NO_APP)),
      list('action', 'All actions', ACTION_CHOICES),
    ],
    days: [day('from'), day('to')],
  };
}

/** Who did it, with what tells them apart from another one of that name. Undefined for nobody. */
function whoOf(row: AuditRow) {
  const { actorId, actorName, actorEmail } = row;
  if (actorId === undefined) return isByHand(row) ? { name: BY_HAND } : undefined;
  const href = searchPath({ user: actorId });
  if (actorName === undefined) return { name: 'Unknown user', detail: actorId, href };
  return { name: actorName, detail: actorEmail, href };
}

/** The app with the name that it had then. */
function appOf({ clientId, appName }: AuditRow, existing: ReadonlySet<string>) {
  if (clientId === undefined) return undefined;
  const href = searchPath({ app: clientId });
  if (appName === undefined) return { name: NO_APP, detail: clientId, href };
  return { name: appName, deleted: !existing.has(clientId), href };
}

type Choices = Partial<Record<keyof FilterForm, Choice[]>>;

/** What was exported, in the words of the form. No line for what the code does not know. */
function linesOfExport({ action, details }: AuditRow, choices: Choices): string[] {
  const filters = details?.filters;
  if (action !== 'audit.exported' || typeof filters !== 'object' || filters === null) return [];
  if (Array.isArray(filters)) return [];
  if ('own' in filters && filters.own === true) return ['Their own activity'];
  if (Object.keys(filters).length === 0) return ['All events'];
  const typed = typedOf(filters);
  return (Object.keys(LABELS) as (keyof FilterForm)[]).flatMap(field => {
    const value = typed[field];
    if (value === undefined) return [];
    const known = choices[field]?.find(one => one.value === value);
    return [`${LABELS[field]}: ${known?.label ?? value}`];
  });
}

/** The events as the page shows them. An app that is not in `apps` was deleted. */
export function eventViews(rows: AuditRow[], { users, apps }: Existing) {
  const existing = new Set(apps.map(({ clientId }) => clientId));
  const choices: Choices = {
    ...{ user: users.map(userChoice), app: apps.map(appChoice), action: ACTION_CHOICES },
  };
  return rows.map(row => ({
    ...{ id: row.id, time: secondsView(row.at), who: whoOf(row), app: appOf(row, existing) },
    ...{ label: labelOf(row.action), action: row.action },
    lines: [...linesOf(row), ...linesOfExport(row, choices)],
    ...{ ip: row.ip, onToken: row.ip !== undefined && ASKED_ON_TOKEN.has(row.action) },
    ...{ result: resultOf(row), failed: row.outcome === 'failed' },
  }));
}
