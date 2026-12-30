import {
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  Inject,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { Request } from 'express';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { SignInRedirect } from '../http/error-pages.filter.js';
import { type User, UsersRepository } from '../users/users.repository.js';
import { readSsoCookie } from './cookie.js';
import { SsoService } from './sso.service.js';

// GAP(G25): the key that the library's `@Public()` writes, which it does not export. If it changes,
// every route is closed.
const IS_PUBLIC_KEY = 'mik3dev:auth:public';

/** What a route behind `AdminGuard` receives. */
export type AdminRequest = Request & { admin: User; adminSid: string; adminCookie: string };

/** Global: every route needs a signed-in admin, unless the library's `@Public()` marks it. */
@Injectable()
export class AdminGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly sso: SsoService,
    private readonly users: UsersRepository,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'secureCookies'>,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const targets = [context.getHandler(), context.getClass()];
    if (this.reflector.getAllAndOverride<boolean>(IS_PUBLIC_KEY, targets)) return true;
    const request = context.switchToHttp().getRequest<Request & Partial<AdminRequest>>();
    const found = await this.signedIn(request);
    if (found === undefined) {
      const navigates = request.method === 'GET' || request.method === 'HEAD';
      throw navigates ? new SignInRedirect() : new UnauthorizedException();
    }
    if (!found.user.isAdmin) throw new ForbiddenException();
    request.admin = found.user;
    request.adminSid = found.sid;
    request.adminCookie = found.cookie;
    return true;
  }

  /** Read on every request, so that a demotion or a block takes effect at once. */
  private async signedIn(
    request: Request,
  ): Promise<{ user: User; sid: string; cookie: string } | undefined> {
    const cookie = readSsoCookie(request, this.config);
    if (cookie === undefined) return undefined;
    const session = await this.sso.find(cookie);
    const user = session && (await this.users.findById(session.userId));
    if (session === undefined || user === undefined || user.disabled) return undefined;
    return { user, sid: session.sid, cookie };
  }
}
