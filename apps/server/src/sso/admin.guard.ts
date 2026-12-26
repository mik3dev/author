import {
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  Inject,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { IS_PUBLIC_KEY } from '@mik3dev/nestjs-auth';
import type { Request } from 'express';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { SignInRedirect } from '../http/error-pages.filter.js';
import { type User, UsersRepository } from '../users/users.repository.js';
import { readSsoCookie } from './cookie.js';
import { SsoService } from './sso.service.js';

/** What a route behind `AdminGuard` receives. */
export type AdminRequest = Request & { admin: User };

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
    const user = await this.userOf(request);
    if (user === undefined) {
      const navigates = request.method === 'GET' || request.method === 'HEAD';
      throw navigates ? new SignInRedirect() : new UnauthorizedException();
    }
    if (!user.isAdmin) throw new ForbiddenException();
    request.admin = user;
    return true;
  }

  /** Read on every request, so that a demotion or a block takes effect at once. */
  private async userOf(request: Request): Promise<User | undefined> {
    const session = await this.sso.find(readSsoCookie(request, this.config));
    const user = session && (await this.users.findById(session.userId));
    return user?.disabled ? undefined : user;
  }
}
