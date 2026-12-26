import { Logger } from '@nestjs/common';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logEvent } from './events.js';

describe('logEvent', () => {
  afterEach(() => vi.restoreAllMocks());

  it('writes one JSON line with the event name, which fields cannot override', () => {
    const log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => {});
    logEvent('login.failed', { event: 'forged', ip: '127.0.0.1\nforged line', attempts: 2 });
    expect(log).toHaveBeenCalledOnce();
    const line = log.mock.calls[0]![0] as string;
    expect(line).not.toContain('\n');
    expect(JSON.parse(line)).toEqual({
      event: 'login.failed',
      ip: '127.0.0.1\nforged line',
      attempts: 2,
    });
  });
});
