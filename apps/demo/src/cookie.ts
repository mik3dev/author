import type { CookieOptions, Request, Response } from 'express';
import type { DemoConfig } from './config.js';

// The same rules as author's own cookie (apps/server/src/sso/cookie.ts).
//
// What stays open on http://localhost: a browser does not keep the ports of a host apart, and
// without https there is no `__Host-` prefix. A page on another port of localhost can replace this
// cookie with one of its own session, and so show the person somebody else's login. On https the
// prefix closes this.

type CookieConfig = Pick<DemoConfig, 'publicUrl'>;

const isHttps = ({ publicUrl }: CookieConfig): boolean => publicUrl.startsWith('https:');

// Cookies are shared between the ports of a host: author's is called `author`.
const nameOf = (config: CookieConfig): string =>
  isHttps(config) ? '__Host-author-demo' : 'author-demo';

const optionsOf = (config: CookieConfig): CookieOptions => ({
  httpOnly: true,
  sameSite: 'lax',
  path: '/',
  secure: isHttps(config),
});

// Only the spaces that RFC 6265 allows. `trim()` also removes others, and would take a cookie that
// a browser does not protect (NBSP + `__Host-…`) for the protected one.
const unpadded = (text: string): string => text.replace(/^[ \t]+|[ \t]+$/g, '');

/** The cookie's value; none when it comes twice, because one of them may be planted. */
export function readCookie(req: Request, config: CookieConfig): string | undefined {
  const name = nameOf(config);
  const values = (req.headers.cookie ?? '')
    .split(';')
    .map(unpadded)
    .filter(pair => pair.startsWith(`${name}=`))
    .map(pair => pair.slice(name.length + 1));
  return values.length === 1 ? values[0] : undefined;
}

export function setCookie(res: Response, config: CookieConfig, value: string): void {
  res.cookie(nameOf(config), value, optionsOf(config));
}

export function clearCookie(res: Response, config: CookieConfig): void {
  res.clearCookie(nameOf(config), optionsOf(config));
}
