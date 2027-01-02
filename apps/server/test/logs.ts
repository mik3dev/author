import { inspect } from 'node:util';
import { Logger } from '@nestjs/common';
import { vi } from 'vitest';
import { AuditLog } from '../src/audit/audit-log.js';
import type { EventName } from '../src/events.js';
import type { TestServer } from './harness.js';

type Line = Record<string, unknown>;

/** Without when, where and which row: most tests are about what happened. A login says where. */
function whatHappened(line: Line): Line {
  const left = ['at', 'auditId', ...(String(line.event).startsWith('login.') ? [] : ['ip'])];
  return Object.fromEntries(Object.entries(line).filter(([name]) => !left.includes(name)));
}

/** The events of one name logged from now on. */
export function captureEvents(name: EventName) {
  const { raw } = captureLogs();
  return () =>
    raw()
      .filter(({ event }) => event === name)
      .map(whatHappened);
}

/** The same for a warning: its line comes after the answer. */
export function captureWarnings({ app }: Pick<TestServer, 'app'>, name: EventName) {
  const events = captureEvents(name);
  return async (): Promise<Line[]> => {
    await app.get(AuditLog).settled();
    return events();
  };
}

const LEVELS = ['log', 'warn', 'error', 'debug', 'verbose', 'fatal'] as const;
const WHOLE = { depth: null, maxArrayLength: null, maxStringLength: null };

/** As the real logger prints it: an object or an error with all that it has, also `detail`. */
const printed = (value: unknown): string =>
  typeof value === 'string' ? value : inspect(value, WHOLE);

/**
 * Every argument of every call from now on, of any level, until `stop`. Prints nothing. No spy of
 * Vitest: one that the test had made before would be the same one, and gone after `stop`.
 */
export function captureEverything(): { lines: string[]; stop(): void } {
  const lines: string[] = [];
  const record = (...args: unknown[]): void => void lines.push(...args.map(printed));
  const before = LEVELS.map(level => [level, Reflect.get(Logger.prototype, level)] as const);
  Object.assign(Logger.prototype, Object.fromEntries(LEVELS.map(level => [level, record])));
  return { lines, stop: () => void Object.assign(Logger.prototype, Object.fromEntries(before)) };
}

/** What is logged from now on, until the mocks are restored. */
export function captureLogs() {
  const log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => {});
  const lines = (): string[] => log.mock.calls.map(([line]) => String(line));
  /** Every event, with all its fields. */
  const raw = (): Line[] =>
    lines()
      .filter(line => line.startsWith('{'))
      .map(line => JSON.parse(line) as Line);
  const events = (): Line[] =>
    raw()
      .filter(({ event }) => event === 'admin.action')
      .map(whatHappened);
  return { lines, events, raw };
}
