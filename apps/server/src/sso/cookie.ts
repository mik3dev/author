import type { CookieOptions, Request, Response } from 'express';
import type { ServerConfig } from '../config.js';

type CookieConfig = Pick<ServerConfig, 'secureCookies'>;

// The prefix makes the browser refuse the cookie when another host or path sets it, but it needs
// `Secure`, which not every browser accepts over http on a loopback host.
const nameOf = ({ secureCookies }: CookieConfig): string =>
  secureCookies ? '__Host-author' : 'author';

// No lifetime: the browser forgets it when it closes, the server decides how long it is worth.
const optionsOf = ({ secureCookies }: CookieConfig): CookieOptions => ({
  httpOnly: true,
  sameSite: 'lax',
  path: '/',
  secure: secureCookies,
});

// Only the spaces that RFC 6265 allows. `trim()` also removes others, and would take a cookie that
// a browser does not protect (NBSP + `__Host-author`) for the protected one.
const unpadded = (text: string): string => text.replace(/^[ \t]+|[ \t]+$/g, '');

/** The cookie's value; none when it comes twice, because one of them may be planted. */
export function readSsoCookie(req: Request, config: CookieConfig): string | undefined {
  const name = nameOf(config);
  const values = (req.headers.cookie ?? '')
    .split(';')
    .map(unpadded)
    .filter(pair => pair.startsWith(`${name}=`))
    .map(pair => pair.slice(name.length + 1));
  return values.length === 1 ? values[0] : undefined;
}

export function setSsoCookie(res: Response, config: CookieConfig, value: string): void {
  res.cookie(nameOf(config), value, optionsOf(config));
}

export function clearSsoCookie(res: Response, config: CookieConfig): void {
  res.clearCookie(nameOf(config), optionsOf(config));
}
