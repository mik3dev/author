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
import type { Request } from 'express';
import type { Actor } from '../audit/audit-event.js';
import { AuditLog } from '../audit/audit-log.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { SignInRedirect } from '../http/error-pages.filter.js';
import { type User, UsersRepository } from '../users/users.repository.js';
import { readSsoCookie } from './cookie.js';
import { SsoService } from './sso.service.js';

/** What a route behind `AdminGuard` receives. */
export type AdminRequest = Request & { admin: User; adminSid: string; adminCookie: string };

/** Who makes the change, for its event. */
export const actorOf = ({ admin, adminSid }: AdminRequest): Actor => ({
  actorId: admin.id,
  sid: adminSid,
});

/** Global: every route needs a signed-in admin, unless the library's `@Public()` marks it. */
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
    const request = context.switchToHttp().getRequest<Request & Partial<AdminRequest>>();
    const found = await this.signedIn(request);
    if (found === undefined) {
      const navigates = request.method === 'GET' || request.method === 'HEAD';
      throw navigates ? new SignInRedirect() : new UnauthorizedException();
    }
    if (!found.user.isAdmin) {
      const { id } = found.user;
      const who = { actorId: id, userId: id, sid: found.sid };
      this.audit.warn({ action: 'console.refused', reason: 'not_allowed', ...who });
      throw new ForbiddenException();
    }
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
