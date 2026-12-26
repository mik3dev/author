import type { IncomingMessage, ServerResponse } from 'node:http';

// `form-action` also holds for every redirect that follows a post, in the app too: a form that leads
// to another site ends on a page of ours, and that page goes on.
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
