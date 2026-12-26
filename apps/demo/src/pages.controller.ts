import { Controller, Get, Inject, Logger, Post, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import { DEMO_CONFIG, type DemoConfig } from './config.js';
import { codeOf, type Failure, failureOf, STALE_LOGIN } from './failures.js';
import { type Credentials, finishLogin, type LoginResult, startLogin } from './oidc.js';
import { type DemoSession, Sessions } from './sessions.js';

// Cookies are shared between the ports of a host: author's is called `author`.
const COOKIE = 'author-demo';

const sessionId = (req: Request): string | undefined =>
  (req.headers.cookie ?? '')
    .split(';')
    .map(part => part.trim())
    .find(part => part.startsWith(`${COOKIE}=`))
    ?.slice(COOKIE.length + 1);

/** A form field, trimmed: pasted values often carry a space. Undefined when absent or repeated. */
function field(req: Request, name: string): string | undefined {
  const value: unknown = (req.body as Record<string, unknown> | undefined)?.[name];
  return typeof value === 'string' ? value.trim() : undefined;
}

const json = (value: unknown): string => JSON.stringify(value, null, 2) ?? 'Not a JWT';

const signedIn = ({ subject, scope, idToken, accessToken }: LoginResult) => ({
  title: 'Signed in',
  subject,
  scope,
  tokens: [
    { name: 'ID token', header: json(idToken?.header), claims: json(idToken?.claims) },
    { name: 'Access token', header: json(accessToken?.header), claims: json(accessToken?.claims) },
  ],
});

@Controller()
export class PagesController {
  private readonly logger = new Logger('Login');

  constructor(
    @Inject(DEMO_CONFIG) private readonly config: DemoConfig,
    private readonly sessions: Sessions,
  ) {}

  @Get('healthz')
  health(): { ok: boolean } {
    return { ok: true };
  }

  @Get()
  home(@Req() req: Request, @Res() res: Response): void {
    const session = this.sessions.get(sessionId(req));
    if (session?.result) return res.render('signed-in', signedIn(session.result));
    const { publicUrl, issuer } = this.config;
    res.render('home', {
      title: 'Test a login',
      redirectUri: `${publicUrl}/callback`,
      postLogoutUri: `${publicUrl}/`,
      audience: `${publicUrl}/api`,
      newAppUrl: `${issuer}/console/apps/new`,
      clientId: session?.credentials.clientId,
    });
  }

  /** From the form, or with no fields: again, with the credentials of this session. */
  @Post('login')
  async login(@Req() req: Request, @Res() res: Response): Promise<void> {
    const old = sessionId(req);
    const credentials = this.credentialsOf(req, this.sessions.get(old));
    if (!credentials) {
      return this.fail(res, {
        status: 400,
        title: 'Enter the client ID',
        text: 'The demo needs the client ID of the app that you registered in author.',
      });
    }
    // Always a new session: nothing of an earlier login, and no id that somebody else chose.
    const id = this.newSession(res, old, { credentials });
    try {
      const { url, pending } = await startLogin(this.config, credentials);
      this.sessions.replace(id, { credentials, pending });
      res.redirect(303, url.href);
    } catch (error) {
      this.failLogin(res, error);
    }
  }

  @Get('callback')
  async callback(@Req() req: Request, @Res() res: Response): Promise<void> {
    const id = sessionId(req);
    const session = this.sessions.get(id);
    const url = new URL(`${this.config.publicUrl}${req.originalUrl}`);
    const pending = session?.pending;
    // What to check comes from the session, never from the request.
    if (!session || !pending || url.searchParams.get('state') !== pending.state) {
      return this.fail(res, STALE_LOGIN);
    }
    const { credentials } = session;
    this.sessions.replace(id as string, { credentials }); // used once, whatever happens next
    try {
      const result = await finishLogin(pending, url);
      this.newSession(res, id, { credentials, result });
      res.redirect(303, '/');
    } catch (error) {
      this.failLogin(res, error);
    }
  }

  @Post('start-over')
  startOver(@Req() req: Request, @Res() res: Response): void {
    this.sessions.remove(sessionId(req));
    res.clearCookie(COOKIE, this.cookieOptions());
    res.redirect(303, '/');
  }

  private credentialsOf(req: Request, session?: DemoSession): Credentials | undefined {
    const clientId = field(req, 'client_id');
    if (clientId === undefined) return session?.credentials;
    return clientId === ''
      ? undefined
      : { clientId, clientSecret: field(req, 'client_secret') ?? '' };
  }

  private newSession(res: Response, old: string | undefined, session: DemoSession): string {
    this.sessions.remove(old);
    const id = this.sessions.create(session);
    res.cookie(COOKIE, id, this.cookieOptions());
    return id;
  }

  private cookieOptions() {
    const secure = this.config.publicUrl.startsWith('https:');
    return { httpOnly: true, sameSite: 'lax' as const, path: '/', secure };
  }

  private failLogin(res: Response, error: unknown): void {
    this.logger.warn(`Login failed: ${codeOf(error)}`);
    this.fail(res, failureOf(error));
  }

  private fail(res: Response, failure: Failure): void {
    res.status(failure.status).render('error', failure);
  }
}
