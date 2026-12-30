import {
  type CanActivate,
  type ExecutionContext,
  ForbiddenException,
  SetMetadata,
} from '@nestjs/common';
import type { Reflector } from '@nestjs/core';
import type { Request } from 'express';

// GAP(G9): the library checks CSRF only for tokens its cookie extractor reads, and exports no
// check for forms: this is its `passesCsrf` rule, against the issuer's origin.

const CROSS_SITE = 'author:cross-site';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/** Opts a route out of the global CSRF guard (endpoints that clients call from elsewhere). */
export const CrossSite = (): MethodDecorator => SetMetadata(CROSS_SITE, true);

/** Every method the request had, also the one a method override replaced, must be safe. */
function isSafe(request: Request & { originalMethod?: string }): boolean {
  const methods = [request.method, request.originalMethod].filter(m => typeof m === 'string');
  return methods.length > 0 && methods.every(m => SAFE_METHODS.has(m.toUpperCase()));
}

export class CsrfGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly origin: string,
  ) {}

  canActivate(context: ExecutionContext): boolean {
    if (this.reflector.get<boolean>(CROSS_SITE, context.getHandler())) return true;
    const request = context.switchToHttp().getRequest<Request>();
    if (isSafe(request)) return true;
    const { headers } = request;
    if (headers['sec-fetch-site'] === 'same-origin' || headers.origin === this.origin) return true;
    throw new ForbiddenException();
  }
}
