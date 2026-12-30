import { type CanActivate, type ExecutionContext, ForbiddenException } from '@nestjs/common';
import type { Request } from 'express';
import type { IncomingMessage, ServerResponse } from 'node:http';

export const ASSETS_PREFIX = '/assets/';

/**
 * The server's headers, without scripts, and with one difference: the form that starts a login ends
 * at author through redirects, and browsers hold `form-action` over the whole chain.
 */
export function securityHeaders(issuer: string) {
  const csp = [
    "default-src 'none'",
    "style-src 'self'",
    "img-src 'self' data:",
    `form-action 'self' ${issuer}`,
    "base-uri 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
  return (req: IncomingMessage, res: ServerResponse): void => {
    res.setHeader('Content-Security-Policy', csp);
    res.setHeader('Referrer-Policy', 'same-origin');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (!req.url?.startsWith(ASSETS_PREFIX)) res.setHeader('Cache-Control', 'no-store');
  };
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

// GAP(G9): a copy of the copy in apps/server/src/http/csrf.guard.ts. Close both together.

/**
 * The rule of author's own CSRF guard: a post has to come from a page of the demo.
 *
 * It holds for the API too, which only reads today. A POST there would be refused to every caller
 * that is not a page of the demo, even with a good token. A token in a header needs no such guard,
 * because no browser sends it by itself: leave routes that take only that out of this one.
 */
export class CsrfGuard implements CanActivate {
  constructor(private readonly origin: string) {}

  canActivate(context: ExecutionContext): boolean {
    const { method, headers } = context.switchToHttp().getRequest<Request>();
    if (SAFE_METHODS.has(method)) return true;
    if (headers['sec-fetch-site'] === 'same-origin' || headers.origin === this.origin) return true;
    throw new ForbiddenException();
  }
}
