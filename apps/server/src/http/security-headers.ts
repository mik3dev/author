import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Response } from 'express';

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "form-action 'self'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join('; ');
const FORM_ACTION = "form-action 'self'";

/** Where the static files live: the only responses that may be cached by default. */
export const ASSETS_PREFIX = '/assets/';

/**
 * A listener of the HTTP server, not a middleware: Express answers a request target without a path
 * (`x://y`) before it runs any.
 */
export function securityHeaders(req: IncomingMessage, res: ServerResponse): void {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  // A route that may be cached says so itself, and replaces this.
  if (!req.url?.startsWith(ASSETS_PREFIX)) res.setHeader('Cache-Control', 'no-store');
}

/**
 * Lets this response's forms lead to `uri` too: browsers apply `form-action` to the redirect that
 * follows a post. `uri` must already be validated.
 */
export function setFormTargets(res: Response, uri: string): void {
  const { protocol, origin, hostname } = new URL(uri);
  // CSP can name neither a private-use origin nor an IPv6 host: there, the whole scheme.
  const nameable = /^https?:$/.test(protocol) && !hostname.startsWith('[');
  const source = nameable ? origin : protocol;
  const csp = String(res.getHeader('Content-Security-Policy'));
  res.setHeader('Content-Security-Policy', csp.replace(FORM_ACTION, `${FORM_ACTION} ${source}`));
}
