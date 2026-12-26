import {
  type ArgumentsHost,
  InternalServerErrorException,
  Logger,
  NotFoundException,
} from '@nestjs/common';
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
