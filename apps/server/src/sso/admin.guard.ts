import {
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  Inject,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { isPublic } from '@mik3dev/nestjs-auth';
import type { Request, Response } from 'express';
import { toActivity } from '../account/paths.js';
import type { Actor } from '../audit/audit-event.js';
import { AuditLog } from '../audit/audit-log.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { SignInRedirect } from '../http/error-pages.filter.js';
import { type User, UsersRepository } from '../users/users.repository.js';
import { ACCESS, mayOpen } from './access.js';
import { readSsoCookie } from './cookie.js';
import { SsoService } from './sso.service.js';

/** Who is signed in, and with which session. */
export interface Viewer {
  user: User;
  sid: string;
  cookie: string;
}

/** What a route behind `AdminGuard` receives. */
export type ViewerRequest = Request & { viewer: Viewer };

/** Who makes the change, for its event. */
export const actorOf = ({ viewer }: ViewerRequest): Actor => ({
  actorId: viewer.user.id,
  sid: viewer.sid,
});

/**
 * Global: every route needs a signed-in administrator, unless `@AccessFor()` says who else may open
 * it, or the library's `@Public()` opens it to everybody.
 */
@Injectable()
export class AdminGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly sso: SsoService,
    private readonly users: UsersRepository,
    private readonly audit: AuditLog,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'secureCookies'>,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    if (isPublic(this.reflector, context)) return true;
    const http = context.switchToHttp();
    const request = http.getRequest<Request & Partial<ViewerRequest>>();
    // Of the route only: a mark on a controller would also open what is added to it later.
    const access: unknown = this.reflector.get(ACCESS, context.getHandler());
    const found = await this.signedIn(request);
    if (found === undefined) {
      const navigates = request.method === 'GET' || request.method === 'HEAD';
      if (!navigates) throw new UnauthorizedException();
      // The one page that everybody has. The login leads to the console by itself.
      throw access === 'user' ? new SignInRedirect(toActivity('/login')) : new SignInRedirect();
    }
    if (!mayOpen(found.user, access)) {
      const { id } = found.user;
      const who = { actorId: id, userId: id, sid: found.sid };
      this.audit.warn({ action: 'console.refused', reason: 'not_allowed', ...who });
      throw new ForbiddenException();
    }
    request.viewer = found;
    // For the templates, which leave out what the guard would refuse.
    const { locals } = http.getResponse<Response>();
    locals.canManage = mayOpen(found.user, 'admin');
    locals.canAudit = mayOpen(found.user, 'auditor');
    return true;
  }

  /** Read on every request, so that a demotion or a block takes effect at once. */
  private async signedIn(request: Request): Promise<Viewer | undefined> {
    const cookie = readSsoCookie(request, this.config);
    if (cookie === undefined) return undefined;
    const session = await this.sso.find(cookie);
    const user = session && (await this.users.findById(session.userId));
    if (session === undefined || user === undefined || user.disabled) return undefined;
    return { user, sid: session.sid, cookie };
  }
}
