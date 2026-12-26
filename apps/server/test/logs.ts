import { Logger } from '@nestjs/common';
import { vi } from 'vitest';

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
