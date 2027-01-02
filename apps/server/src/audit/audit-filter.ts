import { BadRequestException } from '@nestjs/common';
import { isClientId } from '../apps/apps.repository.js';
import { formField } from '../http/params.js';
import { type Action, ACTIONS } from './audit-event.js';

/** What the events of a search have in common. Each filter that is set counts. */
export interface AuditFilter {
  /** Who did it, or whom it is about. */
  user?: string;
  app?: string;
  action?: Action;
  from?: Date;
  /** Exclusive. */
  until?: Date;
}

/** What the fields of the form hold, and the names of the parameters. */
export type FilterForm = Record<'user' | 'app' | 'action' | 'from' | 'to', string>;

// Lower case, as they are stored and as the list of the form has them.
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const DATE = /^2\d{3}-\d{2}-\d{2}$/;
const DAY_MS = 24 * 60 * 60_000;
const MAX_ID = 2n ** 63n - 1n; // of a `bigint`

/** Midnight UTC, or undefined when there is no such day. */
function parseDay(value: string): Date | undefined {
  const date = new Date(`${value}T00:00:00Z`);
  if (!DATE.test(value) || Number.isNaN(date.getTime())) return undefined;
  return date.toISOString().startsWith(value) ? date : undefined; // 30 February may become 2 March
}

/** The filter of each field that is not empty, or undefined when its value is wrong. */
const PARSERS: Record<keyof FilterForm, (value: string) => AuditFilter | undefined> = {
  user: user => (UUID.test(user) ? { user } : undefined),
  app: app => (isClientId(app) ? { app } : undefined),
  action: value => {
    const action = ACTIONS.find(known => known === value);
    return action && { action };
  },
  from: value => {
    const from = parseDay(value);
    return from && { from };
  },
  to: value => {
    const to = parseDay(value);
    return to && { until: new Date(to.getTime() + DAY_MS) };
  },
};
const FIELDS = Object.keys(PARSERS) as (keyof FilterForm)[];

const DATE_ERROR = 'Enter a date, such as 2027-01-31.';
const ERRORS: FilterForm = {
  user: 'Choose a user from the list.',
  app: 'Choose an app from the list.',
  action: 'Choose an action from the list.',
  from: DATE_ERROR,
  to: DATE_ERROR,
};
const ENDS_TOO_SOON = 'Enter a date that is not before the first one.';

/**
 * Whether it came other than once and as text. Depending on its parser, Express makes an array or an
 * object of `name[]` and `name[x]`, or leaves the brackets in the name.
 */
const isMangled = (params: object, name: string): boolean =>
  Object.keys(params).some(key => key.startsWith(`${name}[`)) ||
  (Object.hasOwn(params, name) && formField(params, name) === undefined);

/**
 * The filters in the address of a search. A wrong one is an error, and never a search without it.
 * The errors do not repeat what was typed.
 */
export function parseFilter(
  params: object,
):
  | { ok: true; filter: AuditFilter; typed: FilterForm }
  | { ok: false; errors: Partial<FilterForm>; typed: FilterForm } {
  const read = FIELDS.map(field => {
    const value = formField(params, field) ?? '';
    if (isMangled(params, field)) return { field, value, filter: undefined };
    return { field, value, filter: value === '' ? {} : PARSERS[field](value) };
  });
  const typed = Object.fromEntries(read.map(({ field, value }) => [field, value])) as FilterForm;
  const filter: AuditFilter = Object.assign({}, ...read.map(one => one.filter));
  const { from, until } = filter;
  const wrong = read.filter(one => one.filter === undefined).map(({ field }) => field);
  const errors: Partial<FilterForm> = {
    ...Object.fromEntries(wrong.map(field => [field, ERRORS[field]])),
    ...(from && until && until <= from && { to: ENDS_TOO_SOON }),
  };
  return Object.keys(errors).length > 0
    ? { ok: false, errors, typed }
    : { ok: true, filter, typed };
}

const MIDNIGHT = /^\d{4}-\d{2}-\d{2}T00:00:00\.000Z$/;

/** The day of a limit in JSON, or the one before it. Undefined when that is no midnight. */
function dayOf(limit: unknown, earlierMs = 0): string | undefined {
  if (typeof limit !== 'string' || !MIDNIGHT.test(limit)) return undefined;
  const ms = Date.parse(limit);
  // 30 February may become 2 March here too.
  if (Number.isNaN(ms) || new Date(ms).toISOString() !== limit) return undefined;
  return new Date(ms - earlierMs).toISOString().slice(0, 10);
}

/**
 * The opposite of `parseFilter`: what was typed for the filters that an event has, in JSON. What is
 * none of them, or is malformed, is left out.
 */
export function typedOf(filters: object): Partial<FilterForm> {
  const { user, app, action, from, until }: Partial<Record<keyof AuditFilter, unknown>> = filters;
  const typed = { user, app, action, from: dayOf(from), to: dayOf(until, DAY_MS) };
  return Object.fromEntries(
    Object.entries(typed).filter(([, value]) => typeof value === 'string' && value !== ''),
  );
}

/** The event that a page goes on from, as text: a `bigint` does not fit a number. */
export function parseBefore(params: object): string | undefined {
  if (isMangled(params, 'before')) throw new BadRequestException();
  const before = formField(params, 'before');
  if (before === undefined) return undefined;
  if (!/^\d{1,19}$/.test(before) || BigInt(before) > MAX_ID) throw new BadRequestException();
  return before;
}
