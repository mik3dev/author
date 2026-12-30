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
