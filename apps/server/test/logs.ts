import { Logger } from '@nestjs/common';
import { vi } from 'vitest';
import type { EventName } from '../src/events.js';

/** The events of one name logged from now on. */
export function captureEvents(name: EventName) {
  const { lines } = captureLogs();
  return () =>
    lines()
      .filter(line => line.startsWith('{'))
      .map(line => JSON.parse(line) as Record<string, unknown>)
      .filter(({ event }) => event === name);
}

/** What is logged from now on, until the mocks are restored. */
export function captureLogs() {
  const log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => {});
  const lines = (): string[] => log.mock.calls.map(([line]) => String(line));
  const events = () =>
    lines()
      .map(line => JSON.parse(line) as Record<string, unknown>)
      .filter(({ event }) => event === 'admin.action');
  return { lines, events };
}
