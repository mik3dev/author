import {
  type ArgumentsHost,
  InternalServerErrorException,
  Logger,
  NotFoundException,
} from '@nestjs/common';
import { DatabaseError } from 'pg';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ErrorPagesFilter } from './error-pages.filter.js';

function answer(exception: unknown, headersSent = false) {
  const res = {
    headersSent,
    setHeader: vi.fn(),
    status: vi.fn().mockReturnThis(),
    render: vi.fn(),
    end: vi.fn(),
    destroy: vi.fn(),
  };
  const host = {
    switchToHttp: () => ({
      getResponse: () => res,
      getRequest: () => ({ headers: { accept: 'text/html' } }),
    }),
  } as unknown as ArgumentsHost;
  new ErrorPagesFilter().catch(exception, host);
  return res;
}

afterEach(() => vi.restoreAllMocks());

describe('ErrorPagesFilter', () => {
  it('logs server errors, also deliberate ones, and not client errors', () => {
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    answer(new NotFoundException());
    expect(error).not.toHaveBeenCalled();
    answer(new InternalServerErrorException('the store is down'));
    expect(error).toHaveBeenCalledWith('the store is down', expect.any(String));
  });

  // The message can quote a value, and `detail` is a row: either may be somebody's email.
  it('logs the code, the constraint and the stack of a Postgres error, and not what it says', () => {
    const log = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const message = 'value "ada@example.com" refused\n    at ada@example.com';
    const error = Object.assign(new DatabaseError(message, 0, 'error'), {
      ...{ code: '23505', constraint: 'users_email_key' },
      detail: 'Key (email)=(ada@example.com) already exists.',
    });
    answer(error);
    const [line, stack] = log.mock.calls[0] as [string, string];
    expect(line).toBe('Postgres error 23505 (users_email_key)');
    // Nest takes it for a stack only in this form.
    expect(stack).toMatch(
      /^Postgres error 23505 \(users_email_key\)\n\s+at .*error-pages\.filter\.spec/,
    );
    expect(stack).not.toContain('ada@');
    answer(Object.assign(new DatabaseError(message, 0, 'error'), { code: '57014', stack: 'ada@' }));
    expect(log.mock.calls[1]).toEqual(['Postgres error 57014', 'Postgres error 57014']);
  });

  it('gives each page its own values: rendering writes into them', () => {
    const [first, second] = [new NotFoundException(), new NotFoundException()].map(
      error => answer(error).render.mock.calls[0]?.[1],
    );
    expect(first).toEqual(second);
    expect(first).not.toBe(second);
  });

  it('cuts a response that already started, so that it does not look complete', () => {
    vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const res = answer(new Error('too late'), true);
    expect(res.destroy).toHaveBeenCalledOnce();
    expect(res.end).not.toHaveBeenCalled();
  });
});
