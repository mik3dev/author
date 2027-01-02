import {
  type ExecutionContext,
  ForbiddenException,
  SetMetadata,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { Public } from '@mik3dev/nestjs-auth';
import { describe, expect, it, vi } from 'vitest';
import type { AuditLog } from '../audit/audit-log.js';
import type { ServerConfig } from '../config.js';
import { SignInRedirect } from '../http/error-pages.filter.js';
import type { User, UsersRepository } from '../users/users.repository.js';
import { ACCESS, AccessFor } from './access.js';
import { actorOf, AdminGuard, type ViewerRequest } from './admin.guard.js';
import type { SsoService } from './sso.service.js';

class Closed {
  route(): void {}

  @Public()
  open(): void {}

  @AccessFor('auditor')
  audited(): void {}

  @AccessFor('user')
  own(): void {}

  @SetMetadata(ACCESS, 'auditors')
  misspelled(): void {}

  @SetMetadata(ACCESS, ['user'])
  unreadable(): void {}
}
@Public()
class Open {
  route(): void {}
}
class MarkedAsAWhole {
  route(): void {}
}
SetMetadata(ACCESS, 'user')(MarkedAsAWhole);

const ADMIN = { id: 'ada', isAdmin: true, isAuditor: false, disabled: false } as User;
const AUDITOR: User = { ...ADMIN, isAdmin: false, isAuditor: true };
const BOTH: User = { ...ADMIN, isAuditor: true };
const USER: User = { ...ADMIN, isAdmin: false };

function setup(user?: User, method = 'GET') {
  const find = vi.fn(async () => (user ? { userId: user.id, sid: 'sid' } : undefined));
  const warn = vi.fn();
  const request: Record<string, unknown> = { method, headers: { cookie: 'author=abc' } };
  const locals: Record<string, unknown> = {};
  const guard = new AdminGuard(
    new Reflector(),
    { find } as unknown as SsoService,
    { findById: async () => user } as unknown as UsersRepository,
    { warn } as unknown as AuditLog,
    { secureCookies: false } as ServerConfig,
  );
  const activate = (type: new () => { route(): void } = Closed, handler = type.prototype.route) =>
    guard.canActivate({
      switchToHttp: () => ({ getRequest: () => request, getResponse: () => ({ locals }) }),
      getHandler: () => handler,
      getClass: () => type,
    } as unknown as ExecutionContext);
  return { activate, find, request, locals, warn };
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
    expect(request.viewer).toEqual({ user: ADMIN, sid: 'sid', cookie: 'abc' });
    expect(actorOf(request as unknown as ViewerRequest)).toEqual({ actorId: 'ada', sid: 'sid' });
  });

  const { route, audited, own, misspelled, unreadable } = Closed.prototype;

  it.each([
    ['no mark', route, { admin: true, auditor: false, user: false }],
    ['the one for auditors', audited, { admin: true, auditor: true, user: false }],
    ['the one for users', own, { admin: true, auditor: true, user: true }],
    ['one that it does not know', misspelled, { admin: true, auditor: false, user: false }],
    ['one that it cannot read', unreadable, { admin: true, auditor: false, user: false }],
  ])('with %s, lets in only who it is for', async (_, handler, may) => {
    for (const [user, allowed] of [
      [ADMIN, may.admin],
      [BOTH, may.admin],
      [AUDITOR, may.auditor],
      [USER, may.user],
    ] as const) {
      const { activate, request, locals, warn } = setup(user);
      if (allowed) {
        expect(await activate(Closed, handler)).toBe(true);
        expect(request.viewer).toMatchObject({ user });
        expect(warn).not.toHaveBeenCalled();
      } else {
        await expect(activate(Closed, handler)).rejects.toThrow(ForbiddenException);
        expect(request.viewer).toBeUndefined();
        expect(locals).toEqual({});
        expect(warn).toHaveBeenCalledOnce();
      }
    }
  });

  it('does not read a mark on a controller: it would open the routes that come later too', async () => {
    await expect(setup(AUDITOR).activate(MarkedAsAWhole)).rejects.toThrow(ForbiddenException);
  });

  it.each([
    ['an administrator', ADMIN, { canManage: true, canAudit: true }],
    ['who is both', BOTH, { canManage: true, canAudit: true }],
    ['an auditor', AUDITOR, { canManage: false, canAudit: true }],
    ['a user', USER, { canManage: false, canAudit: false }],
  ])('tells the templates what %s may do', async (_, user, expected) => {
    const { activate, locals } = setup(user);
    await activate(Closed, own);
    expect(locals).toEqual(expected);
  });

  it.each(['GET', 'HEAD'])('sends %s to the login page without a session', async method => {
    await expect(setup(undefined, method).activate()).rejects.toThrow(SignInRedirect);
  });

  it.each([
    ['to one’s own page, back to it', own, '/login?to=activity'],
    ['to a page of auditors', audited, '/login'],
    ['to any other page', route, '/login'],
  ])('and the way %s', async (_, handler, to) => {
    await expect(setup().activate(Closed, handler)).rejects.toMatchObject({ to });
  });

  it.each(['POST', 'PUT', 'PATCH', 'DELETE'])('answers %s 401 without a session', async method => {
    const error = await setup(undefined, method)
      .activate()
      .catch((e: unknown) => e);
    expect(error).toBeInstanceOf(UnauthorizedException);
    expect(error).not.toBeInstanceOf(SignInRedirect);
  });

  it('refuses a user who is not an admin', async () => {
    const { activate, request, warn } = setup(USER);
    await expect(activate()).rejects.toThrow(ForbiddenException);
    expect(request.viewer).toBeUndefined();
    const who = { actorId: 'ada', userId: 'ada', sid: 'sid' };
    expect(warn.mock.calls).toEqual([
      [{ action: 'console.refused', reason: 'not_allowed', ...who }],
    ]);
  });

  it('counts a user disabled a moment ago as signed out', async () => {
    await expect(setup({ ...ADMIN, disabled: true }).activate()).rejects.toThrow(SignInRedirect);
  });
});
