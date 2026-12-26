import { Controller, Get, Inject, Logger, Post, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import { DEMO_CONFIG, type DemoConfig } from './config.js';
import { clearCookie, readCookie, setCookie } from './cookie.js';
import { codeOf, type Failure, failureOf, STALE_LOGIN } from './failures.js';
import { type Credentials, finishLogin, type LoginResult, startLogin } from './oidc.js';
import { type DemoSession, Sessions } from './sessions.js';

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
    const session = this.sessions.get(readCookie(req, this.config));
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
    const current = readCookie(req, this.config);
    const session = this.sessions.get(current);
    const credentials = this.credentialsOf(req, session);
    if (!credentials) {
      return this.fail(res, {
        status: 400,
        title: 'Enter the client ID',
        text: 'The demo needs the client ID of the app that you registered in author.',
      });
    }
    const typed = field(req, 'client_id') !== undefined;
    // What this attempt puts in the session, and how it knows later that it is still the latest.
    const attempt: DemoSession = { credentials, result: typed ? undefined : session?.result };
    const id = this.keep(res, current, typed, attempt);
    try {
      // ponytail: one pending login per session, so with two tabs only the last one works. Keep the
      // pending logins keyed by `state` if that ever matters.
      const { url, pending } = await startLogin(this.config, credentials);
      if (this.sessions.get(id) === attempt) this.sessions.replace(id, { ...attempt, pending });
      res.redirect(303, url.href);
    } catch (error) {
      // Back to the form, unless a later attempt is on its way.
      if (this.sessions.get(id) === attempt) this.sessions.replace(id, { credentials });
      this.failLogin(res, error);
    }
  }

  /**
   * Credentials typed in the form get a new session, and the old one ends: nothing of an earlier
   * login stays. "Test login again" keeps its session, so that the second request of a double click,
   * which comes with the same cookie, still finds the credentials.
   */
  private keep(
    res: Response,
    current: string | undefined,
    typed: boolean,
    session: DemoSession,
  ): string {
    if (!typed && current !== undefined) {
      this.sessions.replace(current, session);
      return current;
    }
    this.sessions.remove(current);
    return this.newSession(res, session);
  }

  @Get('callback')
  async callback(@Req() req: Request, @Res() res: Response): Promise<void> {
    const id = readCookie(req, this.config);
    const session = this.sessions.get(id);
    // The query only: a request target may also be a whole address, of any host.
    const query = req.originalUrl.indexOf('?');
    const url = new URL(`${this.config.publicUrl}/callback`);
    url.search = query === -1 ? '' : req.originalUrl.slice(query);
    const pending = session?.pending;
    // What to check comes from the session, never from the request.
    if (!session || !pending || url.searchParams.get('state') !== pending.state) {
      return this.fail(res, STALE_LOGIN);
    }
    const { credentials } = session;
    this.sessions.replace(id as string, { credentials }); // used once, whatever happens next
    try {
      const result = await finishLogin(pending, url);
      this.sessions.remove(id); // the id from before the login is worth nothing after it
      this.newSession(res, { credentials, result });
      res.redirect(303, '/');
    } catch (error) {
      this.failLogin(res, error);
    }
  }

  @Post('start-over')
  startOver(@Req() req: Request, @Res() res: Response): void {
    this.sessions.remove(readCookie(req, this.config));
    clearCookie(res, this.config);
    res.redirect(303, '/');
  }

  private credentialsOf(req: Request, session?: DemoSession): Credentials | undefined {
    const clientId = field(req, 'client_id');
    if (clientId === undefined) return session?.credentials;
    return clientId === ''
      ? undefined
      : { clientId, clientSecret: field(req, 'client_secret') ?? '' };
  }

  private newSession(res: Response, session: DemoSession): string {
    const id = this.sessions.create(session);
    setCookie(res, this.config, id);
    return id;
  }

  private failLogin(res: Response, error: unknown): void {
    this.logger.warn(`Login failed: ${codeOf(error)}`);
    this.fail(res, failureOf(error));
  }

  private fail(res: Response, failure: Failure): void {
    res.status(failure.status).render('error', failure);
  }
}
