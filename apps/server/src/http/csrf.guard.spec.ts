import { type ExecutionContext, ForbiddenException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { describe, expect, it } from 'vitest';
import { CrossSite, CsrfGuard } from './csrf.guard.js';

const ISSUER = 'https://auth.example.com';

class Controller {
  checked(): void {}

  @CrossSite()
  open(): void {}
}

async function passes(
  headers: Record<string, string>,
  request: { method?: string; originalMethod?: string } = { method: 'POST' },
  route: 'checked' | 'open' = 'checked',
): Promise<boolean> {
  const context = {
    getType: () => 'http',
    switchToHttp: () => ({ getRequest: () => ({ ...request, headers }) }),
    getHandler: () => Controller.prototype[route],
  } as unknown as ExecutionContext;
  try {
    return await new CsrfGuard(new Reflector(), ISSUER).canActivate(context);
  } catch (error) {
    expect(error).toBeInstanceOf(ForbiddenException);
    return false;
  }
}

describe('CsrfGuard', () => {
  it.each([
    [{ 'sec-fetch-site': 'same-origin' }, true],
    [{ origin: ISSUER }, true],
    [{ origin: 'null' }, false],
    [{ origin: 'https://evil.example' }, false],
    [{ 'sec-fetch-site': 'cross-site' }, false],
    [{}, false],
  ])('%o: %s', async (headers, allowed) => {
    expect(await passes(headers as Record<string, string>)).toBe(allowed);
  });

  it.each(['PUT', 'PATCH', 'DELETE'])('checks %s', async method => {
    expect(await passes({}, { method })).toBe(false);
  });

  it.each(['GET', 'HEAD', 'OPTIONS'])('lets %s through', async method => {
    expect(await passes({}, { method })).toBe(true);
  });

  it('checks a request whose method was rewritten from an unsafe one', async () => {
    expect(await passes({}, { method: 'GET', originalMethod: 'POST' })).toBe(false);
  });

  it('lets a route marked CrossSite through', async () => {
    expect(await passes({}, { method: 'POST' }, 'open')).toBe(true);
  });
});
