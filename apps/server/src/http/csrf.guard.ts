import { CsrfGuard as LibraryCsrfGuard } from '@mik3dev/nestjs-auth';
import { type ExecutionContext, SetMetadata } from '@nestjs/common';
import type { Reflector } from '@nestjs/core';

const CROSS_SITE = 'author:cross-site';

/** Opts a route out of the global CSRF guard (endpoints that clients call from elsewhere). */
export const CrossSite = (): MethodDecorator => SetMetadata(CROSS_SITE, true);

/** The library's check, against the issuer's origin, except on routes marked `@CrossSite()`. */
export class CsrfGuard extends LibraryCsrfGuard {
  constructor(
    private readonly reflector: Reflector,
    origin: string,
  ) {
    super({ allowedOrigins: [origin] });
  }

  override async canActivate(context: ExecutionContext): Promise<boolean> {
    if (this.reflector.get<boolean>(CROSS_SITE, context.getHandler())) return true;
    return super.canActivate(context);
  }
}
