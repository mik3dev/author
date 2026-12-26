import { Controller, Get, Inject, Logger, Post, Req, Res } from '@nestjs/common';
import { Public } from '@mik3dev/nestjs-auth';
import type { Request, Response } from 'express';
import { type ApiAnswer, callApi } from './call-api.js';
import { apiAudience, DEMO_CONFIG, type DemoConfig } from './config.js';
import { clearCookie, readCookie, setCookie } from './cookie.js';
import { codeOf, type Failure, failureOf, isSessionEnd, STALE_LOGIN } from './failures.js';
import {
  type Credentials,
  decode,
  endSessionUrl,
  finishLogin,
  LOGGED_OUT,
  type LoginResult,
  refreshLogin,
  revokeLogin,
  startLogin,
} from './oidc.js';
import { type DemoSession, Sessions } from './sessions.js';

/** A form field, trimmed: pasted values often carry a space. Undefined when absent or repeated. */
function field(req: Request, name: string): string | undefined {
  const value: unknown = (req.body as Record<string, unknown> | undefined)?.[name];
  return typeof value === 'string' ? value.trim() : undefined;
}

const json = (value: unknown): string => JSON.stringify(value, null, 2) ?? 'Not a JWT';

/** A token as the page shows it: read, never raw. */
const shown = (name: string, token: string) => {
  const decoded = decode(token);
  return { name, header: json(decoded?.header), claims: json(decoded?.claims) };
};

const signedIn = (login: LoginResult, answer?: ApiAnswer) => ({
  title: 'Signed in',
  name: login.name,
  scope: login.scope,
  canRefresh: login.refreshToken !== undefined,
  refreshedAt: login.refreshedAt && new Date(login.refreshedAt).toISOString().slice(11, 19),
  answer,
  tokens: [shown('Access token', login.accessToken), shown('ID token', login.idToken)],
});

type Refreshable = DemoSession & { result: LoginResult & { refreshToken: string } };

const canRefresh = (session: DemoSession | undefined): session is Refreshable =>
  session?.result?.refreshToken !== undefined;

/** The pages have sessions of their own, and take no access tokens. */
@Public()
@Controller()
export class PagesController {
  private readonly logger = new Logger('Login');
  /** The refreshes on their way, by session id. */
  private readonly refreshes = new Map<string, Promise<Failure | undefined>>();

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
      audience: apiAudience(this.config),
      newAppUrl: `${issuer}/console/apps/new`,
      clientId: session?.credentials.clientId,
      loggedOut: !session && req.query.state === LOGGED_OUT,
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
    const waiting: DemoSession = { credentials };
    this.sessions.replace(id as string, waiting); // used once, whatever happens next
    try {
      const result = await finishLogin(pending, url);
      if (this.sessions.get(id) === waiting) {
        this.sessions.remove(id); // the id from before the login is worth nothing after it
        this.newSession(res, { credentials, result });
      } else {
        // "Start over", "Log out" or another login came during the exchange, and wins.
        await this.giveBack(result);
      }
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

  @Get('call-api')
  async callApi(@Req() req: Request, @Res() res: Response): Promise<void> {
    const login = this.sessions.get(readCookie(req, this.config))?.result;
    if (!login) return res.redirect(303, '/');
    res.render('signed-in', signedIn(login, await callApi(this.config, login)));
  }

  /**
   * One at a time for each session. A refresh token works once: when it comes twice, author has to
   * assume that somebody stole it, and ends the whole session. Two clicks at once would do just
   * that. So the second one waits for the first, and gets its result.
   */
  // ponytail: in the memory of one process, like the sessions. Several would need a shared lock.
  @Post('refresh')
  async refresh(@Req() req: Request, @Res() res: Response): Promise<void> {
    const id = readCookie(req, this.config);
    const session = this.sessions.get(id);
    if (id === undefined || !canRefresh(session)) return res.redirect(303, '/'); // from an old page
    const running = this.refreshes.get(id) ?? this.refreshNow(id, session);
    this.refreshes.set(id, running);
    const failure = await running;
    if (failure) return this.fail(res, failure);
    res.redirect(303, '/');
  }

  /** Never rejects: a failure is the page for everybody who waits. */
  private async refreshNow(id: string, session: Refreshable): Promise<Failure | undefined> {
    const isCurrent = (): boolean => this.sessions.get(id) === session;
    try {
      const result = await refreshLogin(session.result);
      if (isCurrent()) this.sessions.replace(id, { ...session, result });
      else await this.giveBack(result); // "Log out" or "Start over" came meanwhile, and wins
      return undefined;
    } catch (error) {
      this.logger.warn(`Refresh failed: ${codeOf(error)}`);
      if (!isCurrent()) return undefined;
      if (isSessionEnd(error)) this.sessions.replace(id, { ...session, result: undefined });
      return failureOf(error, 'refresh');
    } finally {
      this.refreshes.delete(id);
    }
  }

  /** Here, and then in author. Its session would otherwise sign the next visitor in at once. */
  @Post('logout')
  async logout(@Req() req: Request, @Res() res: Response): Promise<void> {
    const id = readCookie(req, this.config);
    const session = this.sessions.get(id);
    const login = session?.result;
    if (id !== undefined && login) {
      // The same content in a new object: a refresh or a callback that is on its way sees that its
      // session is gone, and the second request of a double click still finds where to go.
      this.sessions.replace(id, { ...session });
      await this.giveBack(login);
    }
    this.sessions.remove(id);
    clearCookie(res, this.config);
    res.redirect(303, login ? endSessionUrl(this.config, login).href : '/');
  }

  /** Revokes tokens that nobody will use. When it fails, what the user asked for happens anyway. */
  private async giveBack(login: LoginResult): Promise<void> {
    try {
      await revokeLogin(login);
    } catch (error) {
      this.logger.warn(`Revocation failed: ${codeOf(error)}`);
    }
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
    // A copy: Express writes into the object that it renders, and two answers may share this one.
    res.status(failure.status).render('error', { ...failure });
  }
}
