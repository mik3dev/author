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
  type PendingLogin,
  refreshLogin,
  revokeLogin,
  startLogin,
  withName,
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

type Refreshable = LoginResult & { refreshToken: string };

/** The start page, for a button whose session the demo no longer has. */
const FORGOTTEN = '/?forgotten';

const canRefresh = (login: LoginResult | undefined): login is Refreshable =>
  login?.refreshToken !== undefined;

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
      forgotten: !session && req.query.forgotten !== undefined,
    });
  }

  /** From the form, or with no fields: again, with the credentials of this session. */
  @Post('login')
  async login(@Req() req: Request, @Res() res: Response): Promise<void> {
    const current = readCookie(req, this.config);
    // "Test login again" sends no fields: it needs the session that it was made for.
    if (field(req, 'client_id') === undefined && this.isForgotten(current)) {
      return res.redirect(303, FORGOTTEN);
    }
    const session = this.sessions.get(current);
    const credentials = this.credentialsOf(req, session);
    if (!credentials) {
      return this.fail(res, {
        status: 400,
        title: 'Enter the client ID',
        text: 'The demo needs the client ID of the app that you registered in author.',
      });
    }
    const attempt = Symbol('login');
    const id = this.keep(res, current, field(req, 'client_id') !== undefined, {
      credentials,
      attempt,
      result: session?.result,
    });
    try {
      // Known limit: one pending login per session, so with two tabs only the last one works. Keep
      // the pending logins keyed by `state` if that ever matters.
      const { url, pending } = await startLogin(this.config, credentials);
      const latest = this.latest(id, attempt);
      if (latest) this.sessions.replace(id, { ...latest, pending });
      res.redirect(303, url.href);
    } catch (error) {
      this.backToForm(id, attempt);
      this.failLogin(res, error);
    }
  }

  /**
   * Credentials typed in the form get a new session, and the old one ends: nothing of an earlier
   * login stays, and its tokens go back. "Test login again" keeps its session, so that the second
   * request of a double click, which comes with the same cookie, still finds the credentials.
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
    this.forget(session.result);
    return this.newSession(res, { ...session, result: undefined });
  }

  /** The session, while this login is the latest one in it. */
  private latest(id: string | undefined, attempt: symbol): DemoSession | undefined {
    const session = this.sessions.get(id);
    return session?.attempt === attempt ? session : undefined;
  }

  /** After a login that failed: nobody is signed in, unless a later one is on its way. */
  private backToForm(id: string, attempt: symbol): void {
    const latest = this.latest(id, attempt);
    if (!latest) return;
    this.sessions.replace(id, { credentials: latest.credentials });
    this.forget(latest.result);
  }

  @Get('callback')
  async callback(@Req() req: Request, @Res() res: Response): Promise<void> {
    const id = readCookie(req, this.config);
    const session = this.sessions.get(id);
    // The query only: a request target may also be a whole address, of any host.
    const query = req.originalUrl.indexOf('?');
    const url = new URL(`${this.config.publicUrl}/callback`);
    url.search = query === -1 ? '' : req.originalUrl.slice(query);
    if (!id || !session?.attempt || !session.pending) return this.fail(res, STALE_LOGIN);
    const { attempt, pending } = session;
    // What to check comes from the session, never from the request.
    if (url.searchParams.get('state') !== pending.state) return this.fail(res, STALE_LOGIN);
    this.sessions.replace(id, { ...session, pending: undefined }); // once, whatever happens next
    try {
      const result = await this.exchange(pending, url);
      const latest = this.latest(id, attempt);
      if (latest) {
        this.sessions.remove(id); // the id from before the login is worth nothing after it
        this.newSession(res, { credentials: latest.credentials, result });
        this.forget(latest.result); // from the login before this one
      } else {
        // "Start over", "Log out" or another login came during the exchange, and wins.
        await this.giveBack(result);
      }
      res.redirect(303, '/');
    } catch (error) {
      this.backToForm(id, attempt);
      this.failLogin(res, error);
    }
  }

  private async exchange(pending: PendingLogin, url: URL): Promise<LoginResult> {
    const login = await finishLogin(pending, url);
    try {
      return await withName(login);
    } catch (error) {
      this.forget(login);
      throw error;
    }
  }

  @Post('start-over')
  startOver(@Req() req: Request, @Res() res: Response): void {
    const id = readCookie(req, this.config);
    const login = this.sessions.get(id)?.result;
    this.sessions.remove(id);
    this.forget(login);
    clearCookie(res, this.config);
    res.redirect(303, '/');
  }

  // A GET only because this call reads: another site can send a browser here with its cookie. A call
  // that changes something needs a POST, which `CsrfGuard` protects.
  @Get('call-api')
  async callApi(@Req() req: Request, @Res() res: Response): Promise<void> {
    const id = readCookie(req, this.config);
    const login = this.sessions.get(id)?.result;
    if (!login) return this.toStart(res, id);
    res.render('signed-in', signedIn(login, await callApi(this.config, login)));
  }

  /**
   * One at a time for each session. A refresh token works once: when it comes twice, author has to
   * assume that somebody stole it, and ends the whole session. Two clicks at once would do just
   * that. So the second one waits for the first, and gets its result.
   */
  // Known limit: in the memory of one process, like the sessions. Several would need a shared lock.
  @Post('refresh')
  async refresh(@Req() req: Request, @Res() res: Response): Promise<void> {
    const id = readCookie(req, this.config);
    const login = this.sessions.get(id)?.result;
    if (id === undefined || !canRefresh(login)) return this.toStart(res, id); // from an old page
    const running = this.refreshes.get(id) ?? this.refreshNow(id, login);
    this.refreshes.set(id, running);
    const failure = await running;
    if (failure) return this.fail(res, failure);
    res.redirect(303, '/');
  }

  /** Never rejects: a failure is the page for everybody who waits. */
  private async refreshNow(id: string, login: Refreshable): Promise<Failure | undefined> {
    // The login and not the whole session: a "Test login again" may have started meanwhile, and
    // until it ends the user is signed in with this one.
    const current = (): DemoSession | undefined => {
      const session = this.sessions.get(id);
      return session?.result === login ? session : undefined;
    };
    try {
      const result = await refreshLogin(login);
      const session = current();
      if (session) this.sessions.replace(id, { ...session, result });
      else await this.giveBack(result); // "Log out" or "Start over" came meanwhile, and wins
      return undefined;
    } catch (error) {
      this.logger.warn(`Refresh failed: ${codeOf(error)}`);
      const session = current();
      if (!session) return undefined;
      if (isSessionEnd(error)) this.sessions.replace(id, { ...session, result: undefined });
      return failureOf(error, 'refresh');
    } finally {
      this.refreshes.delete(id);
    }
  }

  /**
   * Here, and then in author. Its session would otherwise sign the next visitor in at once.
   *
   * A browser follows only the answer to the last click. So what stays of the session is the way to
   * author, for every click that is still to come, and the cookie that leads to it. For all other
   * pages the login is over before the first wait.
   *
   * Known limit: another button or a reload before the answer is there ends on the start page,
   * with the session in author still open. If that matters, have the start page say so while there
   * is an exit, and offer "Log out" again.
   *
   * What this cannot end is an access token that is already out: the API checks it without asking
   * author, and takes it until it expires. That is why they live for minutes.
   */
  @Post('logout')
  async logout(@Req() req: Request, @Res() res: Response): Promise<void> {
    const id = readCookie(req, this.config);
    const login = this.sessions.get(id)?.result;
    if (id === undefined || !login) return this.leave(res, id);
    const exit = endSessionUrl(this.config, login).href;
    this.sessions.leave(id, exit);
    await this.giveBack(login);
    res.redirect(303, exit);
  }

  /**
   * A "Log out" without a login: the second click of two, or from an old page. The demo forgets
   * long before author does, so its user may still be signed in there. Without an ID token to name
   * the session, author asks them first.
   */
  private leave(res: Response, id: string | undefined): void {
    const exit = this.sessions.exitOf(id);
    if (exit === undefined) {
      this.sessions.remove(id);
      clearCookie(res, this.config);
    }
    res.redirect(303, exit ?? `${this.config.issuer}/end-session`);
  }

  /**
   * Whether the demo holds nothing for this browser, not even the way out of a "Log out": after an
   * hour, after a restart, or when too many came after it.
   */
  private isForgotten(id: string | undefined): boolean {
    return !this.sessions.get(id) && this.sessions.exitOf(id) === undefined;
  }

  private toStart(res: Response, id: string | undefined): void {
    res.redirect(303, this.isForgotten(id) ? FORGOTTEN : '/');
  }

  /** Gives the tokens of a login back that is over, without making anybody wait for author. */
  private forget(login: LoginResult | undefined): void {
    if (login) void this.giveBack(login);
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
