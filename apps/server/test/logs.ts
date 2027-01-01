import { Logger } from '@nestjs/common';
import { vi } from 'vitest';
import type { EventName } from '../src/events.js';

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
