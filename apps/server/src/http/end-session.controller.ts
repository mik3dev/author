import { EnvelopeError } from '@mik3dev/auth-envelope';
import { Controller, Get, Inject, Post, Redirect, Req, Res, UseGuards } from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import { Public } from '@mik3dev/nestjs-auth';
import { ENVELOPE, type Envelope } from '@mik3dev/nestjs-auth/envelope';
import type { Request, Response } from 'express';
import { type AppRecord, AppsRepository } from '../apps/apps.repository.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { logEvent } from '../events.js';
import { DbKeyStore } from '../keys/db-key-store.js';
import { OAuthError } from '../oauth/errors.js';
import { sentOnce } from '../oauth/params.js';
import { withParams } from '../oauth/redirect-uri.js';
import { clearSsoCookie, readSsoCookie } from '../sso/cookie.js';
import { type EndedSession, SsoService } from '../sso/sso.service.js';
import { claimedAudience, verifyForKnownAudience } from '../tokens/known-audience.js';
import { UsersRepository } from '../users/users.repository.js';
import { CrossSite } from './csrf.guard.js';
import { PageException } from './error-pages.filter.js';
import { PAGE_LIMIT, pageLimit } from './page-limit.js';
import { paramsOf } from './params.js';

/** What a valid `id_token_hint` says. */
interface Hint {
  app: AppRecord;
  sid: string;
}

/** A request to sign out, checked. */
interface LogoutRequest {
  app: AppRecord | undefined;
  /** Registered for `app`. */
  redirectUri: string | undefined;
  state: string | undefined;
}

const PATH = '/end-session';
// The ones that mean something here. A form of another site may send more, and they go no further.
const PARAMETERS = ['id_token_hint', 'client_id', 'post_logout_redirect_uri', 'state'];

// The one parameter that takes the place of those of a form. The name of the purpose is part of the
// seal: nothing else that this server seals opens here, nor the other way round.
const SEALED = 'sealed';
const SEALED_FOR = 'end-session';
const SEALED_MS = 5 * 60_000;
// Proxies commonly take 8 KB for a whole request line, and a body may have more.
const MAX_ADDRESS_LENGTH = 8000;

interface Sealed {
  until: number;
  sent: [name: string, value: string][];
}

const refused = (text: string): PageException =>
  new PageException(400, { title: 'This app cannot sign you out', text });

const startAgain = (): PageException =>
  new PageException(400, {
    title: 'Start again from your app',
    text: 'This request to sign out is no longer valid: it took too long, or its address is wrong.',
  });

/** Throws the page for a repeated parameter. */
function readParams(req: Request): URLSearchParams {
  try {
    return sentOnce(paramsOf(req));
  } catch (error) {
    throw error instanceof OAuthError ? refused(error.description) : error;
  }
}

const returnUrl = ({ redirectUri, state }: LogoutRequest): string | undefined =>
  redirectUri === undefined ? undefined : withParams(redirectUri, { state });

/** Where apps send browsers to sign out (OpenID Connect RP-Initiated Logout 1.0). */
@Public()
@Throttle(pageLimit('end-session', PAGE_LIMIT))
@UseGuards(ThrottlerGuard)
@Controller()
export class EndSessionController {
  constructor(
    private readonly apps: AppsRepository,
    private readonly users: UsersRepository,
    private readonly sso: SsoService,
    private readonly keys: DbKeyStore,
    @Inject(ENVELOPE) private readonly envelope: Envelope,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'issuer' | 'secureCookies'>,
  ) {}

  /** Signs out at once only with a hint for the session of this browser. Otherwise it asks. */
  @Get('end-session')
  async endSession(@Req() req: Request, @Res() res: Response): Promise<void> {
    const params = await this.unsealed(readParams(req));
    const hint = await this.readHint(params.get('id_token_hint'));
    const request = await this.check(params, hint?.app ?? (await this.claimedApp(params)));
    const cookie = readSsoCookie(req, this.config);
    const ended = hint && (await this.sso.endHinted(cookie, hint.sid));
    if (ended === undefined) {
      const session = await this.sso.find(cookie);
      const user = session && (await this.users.findById(session.userId));
      if (user !== undefined) return this.ask(res, request, user.email);
      // Without the cookie nothing leads any more to what the apps still have. So it stays, and the
      // user is asked: any site can send a browser here.
      if (await this.sso.hasExpired(cookie)) return this.ask(res, request);
    }
    this.signedOut(res, request, ended);
    const url = returnUrl(request);
    if (url === undefined) return this.donePage(res);
    res.redirect(303, url);
  }

  /**
   * The same with GET: a post from another site does not carry the cookie, and what follows does.
   * With the parameters sealed: the ID token was in a body, and an address stays in the logs of
   * proxies and in the history of the browser.
   */
  @Post('end-session')
  @CrossSite()
  async repeat(@Req() req: Request, @Res() res: Response): Promise<void> {
    const sent = [...readParams(req)].filter(([name]) => PARAMETERS.includes(name));
    if (sent.length === 0) return res.redirect(303, PATH);
    const content: Sealed = { until: Date.now() + SEALED_MS, sent };
    const sealed = await this.envelope.seal(JSON.stringify(content), SEALED_FOR);
    const address = withParams(PATH, { [SEALED]: sealed });
    if (address.length > MAX_ADDRESS_LENGTH) throw refused('The parameters are too long.');
    res.redirect(303, address);
  }

  /**
   * The answer to the question, and the button of the console. Never a redirect to the app: browsers
   * hold every redirect after a form to `form-action`. A page of ours goes there instead.
   */
  @Post('logout')
  async logout(@Req() req: Request, @Res() res: Response): Promise<void> {
    const request = await this.check(readParams(req)); // a hidden field is input too
    this.signedOut(res, request, await this.sso.end(readSsoCookie(req, this.config)));
    this.donePage(res, returnUrl(request));
  }

  /** The address of the form post, asked for again. */
  @Get('logout')
  @Redirect(PATH, 303)
  leave(): void {}

  /** The parameters of the form that `repeat` got, or else those of the address. */
  private async unsealed(params: URLSearchParams): Promise<URLSearchParams> {
    const sealed = params.get(SEALED);
    if (sealed === null) return params;
    try {
      const content = await this.envelope.open(sealed, SEALED_FOR);
      const { until, sent } = JSON.parse(content.toString('utf8')) as Sealed;
      if (until > Date.now()) return new URLSearchParams(sent);
    } catch (error) {
      if (!(error instanceof EnvelopeError)) throw error;
    }
    throw startAgain();
  }

  /** Undefined for anything but a live ID token of ours, for an app that may send browsers here. */
  private async readHint(token: string | null): Promise<Hint | undefined> {
    if (token === null) return undefined;
    const claims = await verifyForKnownAudience(token, this.keys.keyStore, {
      issuer: this.config.issuer,
      typ: 'JWT',
      isKnown: async aud => (await this.apps.findForSignIn(aud)) !== undefined,
    });
    if (typeof claims?.aud !== 'string' || typeof claims.sid !== 'string') return undefined;
    const app = await this.apps.findForSignIn(claims.aud);
    return app && { app, sid: claims.sid };
  }

  /**
   * The app that a hint names without proof, when there is no `client_id`: a refresh gives an app no
   * new ID token, so an expired one may be all it has. Anybody can write it, like a `client_id`, and
   * it is worth the same: never enough to end a session. So nothing else of the hint is read.
   */
  private async claimedApp(params: URLSearchParams): Promise<AppRecord | undefined> {
    const token = params.get('id_token_hint');
    if (token === null || params.has('client_id')) return undefined;
    const audience = claimedAudience(token);
    return audience === undefined ? undefined : this.apps.findForSignIn(audience);
  }

  /** Throws the page of a request that nothing is done for. `hinted` is the app of the hint. */
  private async check(params: URLSearchParams, hinted?: AppRecord): Promise<LogoutRequest> {
    const clientId = params.get('client_id');
    if (hinted !== undefined && clientId !== null && clientId !== hinted.clientId) {
      throw refused('The id_token_hint was issued to another application than the client_id.');
    }
    const app = hinted ?? (clientId === null ? undefined : await this.apps.findForSignIn(clientId));
    if (clientId !== null && app === undefined) throw refused('The application is unknown.');
    const redirectUri = params.get('post_logout_redirect_uri') ?? undefined;
    if (redirectUri !== undefined && app === undefined) {
      throw refused(
        'A post_logout_redirect_uri needs a client_id, or an id_token_hint of a known application.',
      );
    }
    if (redirectUri !== undefined && !app?.postLogoutRedirectUris.includes(redirectUri)) {
      throw refused('The post_logout_redirect_uri is not registered for this application.');
    }
    return { app, redirectUri, state: params.get('state') ?? undefined };
  }

  /** Without `email`, about a session that has expired: whose it was is not for whoever is here. */
  private ask(res: Response, { app, redirectUri, state }: LogoutRequest, email?: string): void {
    const title = email === undefined ? 'Sign out of your apps?' : 'Sign out?';
    const fields = { clientId: app?.clientId, redirectUri, state };
    res.render('logout', { title, email, appName: app?.name, ...fields });
  }

  /** `ended` is undefined when there was no session to end. */
  private signedOut(res: Response, { app }: LogoutRequest, ended: EndedSession | undefined): void {
    clearSsoCookie(res, this.config);
    if (ended === undefined) return;
    logEvent('logout', { ...ended, ...(app !== undefined && { clientId: app.clientId }) });
  }

  /** With `next`, a page that goes on to it by itself. */
  private donePage(res: Response, next?: string): void {
    const words = next
      ? { text: 'Taking you back to your app.', link: { href: next, label: 'Continue' } }
      : { text: 'You can close this page.', link: { href: '/login', label: 'Sign in' } };
    res.status(200).render('message', { title: 'You are signed out', ...words, refresh: next });
  }
}
