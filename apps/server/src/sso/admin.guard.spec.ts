import { type ExecutionContext, ForbiddenException, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { Public } from '@mik3dev/nestjs-auth';
import { describe, expect, it, vi } from 'vitest';
import type { AuditLog } from '../audit/audit-log.js';
import type { ServerConfig } from '../config.js';
import { SignInRedirect } from '../http/error-pages.filter.js';
import type { User, UsersRepository } from '../users/users.repository.js';
import { AdminGuard } from './admin.guard.js';
import type { SsoService } from './sso.service.js';

class Closed {
  route(): void {}

  @Public()
  open(): void {}
}
@Public()
class Open {
  route(): void {}
}

const ADMIN = { id: 'ada', isAdmin: true, disabled: false } as User;

function setup(user?: User, method = 'GET') {
  const find = vi.fn(async () => (user ? { userId: user.id, sid: 'sid' } : undefined));
  const warn = vi.fn();
  const request: Record<string, unknown> = { method, headers: { cookie: 'author=abc' } };
  const guard = new AdminGuard(
    new Reflector(),
    { find } as unknown as SsoService,
    { findById: async () => user } as unknown as UsersRepository,
    { warn } as unknown as AuditLog,
    { secureCookies: false } as ServerConfig,
  );
  const activate = (type: typeof Closed | typeof Open = Closed, handler = type.prototype.route) =>
    guard.canActivate({
      switchToHttp: () => ({ getRequest: () => request }),
      getHandler: () => handler,
      getClass: () => type,
    } as unknown as ExecutionContext);
  return { activate, find, request, warn };
}

describe('AdminGuard', () => {
  it('lets public routes and controllers through without looking at the session', async () => {
    const { activate, find } = setup();
    expect(await activate(Closed, Closed.prototype.open)).toBe(true);
    expect(await activate(Open)).toBe(true);
    expect(find).not.toHaveBeenCalled();
  });

  it('lets an admin through and hands the user to the route', async () => {
    const { activate, find, request } = setup(ADMIN, 'POST');
    expect(await activate()).toBe(true);
    expect(find).toHaveBeenCalledWith('abc');
    expect(request.admin).toBe(ADMIN);
  });

  it.each(['GET', 'HEAD'])('sends %s to the login page without a session', async method => {
    await expect(setup(undefined, method).activate()).rejects.toThrow(SignInRedirect);
  });

  it.each(['POST', 'PUT', 'PATCH', 'DELETE'])('answers %s 401 without a session', async method => {
    const error = await setup(undefined, method)
      .activate()
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(UnauthorizedException);
    expect(error).not.toBeInstanceOf(SignInRedirect);
  });

  it('refuses a user who is not an admin', async () => {
    const { activate, request, warn } = setup({ ...ADMIN, isAdmin: false });
    await expect(activate()).rejects.toThrow(ForbiddenException);
    expect(request.admin).toBeUndefined();
    const who = { actorId: 'ada', userId: 'ada', sid: 'sid' };
    expect(warn.mock.calls).toEqual([
      [{ action: 'console.refused', reason: 'not_allowed', ...who }],
    ]);
  });

  it('counts a user disabled a moment ago as signed out', async () => {
    await expect(setup({ ...ADMIN, disabled: true }).activate()).rejects.toThrow(SignInRedirect);
  });
});
