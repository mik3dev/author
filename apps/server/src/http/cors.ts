import type { NextFunction, Request, Response } from 'express';
import type { AppsRepository } from '../apps/apps.repository.js';

/** An address that apps call, and the methods of its routes. */
interface AppEndpoint {
  pattern: RegExp;
  methods: string;
}

/** As Express matches a route: in any letter case, and with one slash more at the end. */
const endpoint = (path: string, methods: string): AppEndpoint => ({
  pattern: new RegExp(`^${path.replaceAll('.', '\\.')}/?$`, 'i'),
  methods,
});

// The one list of what apps call, and browsers only from the pages of an app. It decides which
// answers other sites may read, and which errors are JSON.
const APP_ENDPOINTS: readonly AppEndpoint[] = [
  endpoint('/token', 'POST'),
  endpoint('/revoke', 'POST'),
  endpoint('/userinfo', 'GET, POST'),
  endpoint('/.well-known/openid-configuration', 'GET'),
  endpoint('/.well-known/oauth-authorization-server', 'GET'),
  endpoint('/.well-known/jwks.json', 'GET'), // the route is the library's
];

export const appEndpointOf = ({ path }: Pick<Request, 'path'>): AppEndpoint | undefined =>
  APP_ENDPOINTS.find(({ pattern }) => pattern.test(path));

type Middleware = (req: Request, res: Response, next: NextFunction) => Promise<void>;

/**
 * Lets the pages of public apps read the answers of the endpoints above. It goes before whatever can
 * refuse a request, so that errors carry the headers too. If the look-up fails, Express passes the
 * error on.
 *
 * Not Nest's `enableCors`: that leaves `Vary` out of the answers to everybody else, which a shared
 * cache would then give to an app.
 */
export function corsFor(apps: Pick<AppsRepository, 'isPublicOrigin'>): Middleware {
  return async function cors(req, res, next) {
    const called = appEndpointOf(req);
    if (called === undefined) return next();
    res.vary('Origin');
    const { origin } = req.headers;
    const allowed = origin !== undefined && (await apps.isPublicOrigin(origin));
    if (allowed) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Expose-Headers', 'WWW-Authenticate');
    }
    if (req.method !== 'OPTIONS') return next();
    if (allowed) {
      res.setHeader('Access-Control-Allow-Methods', called.methods);
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
      res.setHeader('Access-Control-Max-Age', '600');
    }
    res.status(204).end();
  };
}

/**
 * Whether the page of a site that is no public app asks, by what `corsFor` has answered. A browser
 * sends no `Origin` with an image or a `no-cors` fetch, but it does say that it is one. Clients that
 * are no browser send neither header.
 */
export function isForeignPage({ headers }: Request, res: Response): boolean {
  const isBrowser = headers.origin !== undefined || headers['sec-fetch-site'] !== undefined;
  return isBrowser && !res.hasHeader('Access-Control-Allow-Origin');
}
