import {
  Body,
  Controller,
  Get,
  Inject,
  Post,
  Query,
  Req,
  Res,
  UseGuards,
  UseInterceptors,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import { Public } from '@mik3dev/nestjs-auth';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import type { Request, Response } from 'express';
import { ACTIVITY, TO_ACTIVITY, toActivity } from '../account/paths.js';
import { AuditLog } from '../audit/audit-log.js';
import { recordEvent } from '../audit/record.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { PAGE_LIMIT, pageLimit } from '../http/page-limit.js';
import { formField } from '../http/params.js';
import { nextStep } from '../oauth/authorize-request.js';
import { sha256Hex } from '../opaque.js';
import { SetupService } from '../setup/setup.service.js';
import { mayOpen } from '../sso/access.js';
import { readSsoCookie, setSsoCookie } from '../sso/cookie.js';
import {
  type RestrictedSession,
  SessionRefused,
  type SsoSession,
  SsoService,
} from '../sso/sso.service.js';
import { passwordProblem } from '../users/passwords.js';
import { temporaryPasswordExpired, type User, UsersRepository } from '../users/users.repository.js';
import {
  AuthorizationFlow,
  type PendingRequest,
  startAgain,
  withRequest,
} from './authorization-flow.js';
import { LoginQueueInterceptor } from './login-queue.interceptor.js';
import { LoginThrottlerGuard, PasswordChangeThrottlerGuard } from './login-throttler.guard.js';

const TITLES = { login: 'Sign in', 'change-password': 'Choose a new password' } as const;
// What a redirect to the sign-in form may ask it to say: a word from this list, never its own text.
const NOTICES = new Map([['admin-created', 'Administrator created. Sign in to continue.']]);
// 32 random bytes in base64url, like every opaque value of this server.
const REQUEST_ID = /^[A-Za-z0-9_-]{43}$/;

// What takes no password. The forms with one have the limits of LoginThrottlerGuard.
const LOGIN_PAGES = pageLimit('login', PAGE_LIMIT);

/** The authorization request that a login belongs to. */
type Pending = PendingRequest & { id: string };

/** Administrators and auditors: `/console` leads each to their first page. */
const opensConsole = (user: User): boolean => mayOpen(user, 'auditor');

/**
 * Whether the login is to see one's own activity. Of `to`, only the one word counts, also twice or
 * beside others. The rest is as if it was not there, and so is all of it in a login for an app.
 */
const isForActivity = (params: object, pending: Pending | undefined): boolean =>
  pending === undefined && [(params as { to?: unknown }).to].flat().includes(TO_ACTIVITY);

/** Where a user goes who is signed in, when no app waits for them. */
function homeOf(user: User, forActivity: boolean): string {
  if (forActivity) return ACTIVITY;
  return opensConsole(user) ? '/console' : '/login';
}

/** An address of the login that goes on with what it is for. */
const goOn = (path: string, pending: Pending | undefined, forActivity: boolean): string =>
  forActivity ? toActivity(path) : withRequest(path, pending?.id);

function requestIdOf(params: object): string | undefined {
  if (!Object.hasOwn(params, 'request')) return undefined;
  const id = formField(params, 'request');
  if (id === undefined || !REQUEST_ID.test(id)) throw startAgain();
  return id;
}

@Public()
@Controller('login')
export class LoginController {
  constructor(
    private readonly users: UsersRepository,
    private readonly passwords: PasswordService,
    private readonly sso: SsoService,
    private readonly flow: AuthorizationFlow,
    private readonly setup: SetupService,
    private readonly audit: AuditLog,
    @Inject(SERVER_CONFIG) private readonly config: ServerConfig,
  ) {}

  @Get()
  @Throttle(LOGIN_PAGES)
  @UseGuards(ThrottlerGuard)
  async show(@Req() req: Request, @Query() query: object, @Res() res: Response): Promise<void> {
    const pending = await this.pendingOf(query);
    const session = await this.sso.find(readSsoCookie(req, this.config));
    if (pending !== undefined) return this.resume(res, pending, session);
    // Nobody could pass the form of a server that has no account yet.
    if (session === undefined && (await this.setup.isOpen())) return res.redirect(303, '/setup');
    const user = session && (await this.users.findById(session.userId));
    const forActivity = isForActivity(query, pending);
    if (user === undefined) {
      const notice = NOTICES.get(formField(query, 'notice') ?? '');
      return this.formPage(res, 'login', undefined, { forActivity, notice });
    }
    const home = homeOf(user, forActivity);
    if (home !== '/login') return res.redirect(303, home);
    res.render('message', {
      title: 'You are signed in',
      text: 'You can close this page, or go back to your app.',
      activity: ACTIVITY,
      link: { href: '/end-session', label: 'Sign out' },
    });
  }

  @Post()
  @UseGuards(LoginThrottlerGuard)
  @UseInterceptors(LoginQueueInterceptor)
  async submit(
    @Req() req: Request,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const pending = await this.pendingOf(body); // before the password: it may be no use any more
    const forActivity = isForActivity(body, pending);
    const email = formField(body, 'email');
    const signedIn = await this.signIn(req, res, email, formField(body, 'password') ?? '');
    if (signedIn === undefined) {
      return this.formPage(res.status(401), 'login', pending, { forActivity, email, failed: true });
    }
    const { user, session } = signedIn;
    if (user.mustChangePassword) {
      return res.redirect(303, goOn('/login/password', pending, forActivity));
    }
    await this.finish(res, pending, session, homeOf(user, forActivity));
  }

  /** Yes to a native app, from a user who is signed in. No password, so not the limits of a login. */
  @Post('confirm')
  @Throttle(LOGIN_PAGES)
  @UseGuards(ThrottlerGuard)
  async confirm(
    @Req() req: Request,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const pending = await this.pendingOf(body);
    const session = await this.sso.find(readSsoCookie(req, this.config));
    // The page named the user of one session. Who signed in since, in another tab, was not asked.
    const asked = session?.sid === formField(body, 'sid');
    await this.finish(res, pending, asked ? session : undefined);
  }

  @Get('password')
  @Throttle(LOGIN_PAGES)
  @UseGuards(ThrottlerGuard)
  async showPassword(
    @Req() req: Request,
    @Query() query: object,
    @Res() res: Response,
  ): Promise<void> {
    const pending = await this.pendingOf(query);
    const forActivity = isForActivity(query, pending);
    const found = await this.restricted(req);
    if (found === undefined) return res.redirect(303, goOn('/login', pending, forActivity));
    this.formPage(res, 'change-password', pending, { forActivity, email: found.user.email });
  }

  @Post('password')
  @UseGuards(PasswordChangeThrottlerGuard)
  @UseInterceptors(LoginQueueInterceptor)
  async changePassword(
    @Req() req: Request,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const pending = await this.pendingOf(body);
    const forActivity = isForActivity(body, pending);
    const again = goOn('/login', pending, forActivity);
    const found = await this.restricted(req);
    if (found === undefined) return this.finish(res, pending, undefined, again);
    const { user, session } = found;
    const password = formField(body, 'password') ?? '';
    const error = await this.newPasswordProblem(user, password);
    if (error !== undefined) {
      const { email } = user;
      return this.formPage(res.status(400), 'change-password', pending, {
        forActivity,
        email,
        error,
      });
    }
    const opened = await this.replacePassword(req, res, session, password);
    await this.finish(res, pending, opened, opened ? homeOf(user, forActivity) : again);
  }

  /** The request that the page or form names. Throws the "Start again" page when it is not valid. */
  private async pendingOf(params: object): Promise<Pending | undefined> {
    const id = requestIdOf(params);
    if (id === undefined) return undefined;
    const found = await this.flow.load(id);
    if (found === undefined) throw startAgain();
    return { ...found, id };
  }

  /** Skips the form when the session is good enough for the request. */
  private async resume(
    res: Response,
    pending: Pending,
    session: SsoSession | undefined,
  ): Promise<void> {
    const { id, request, app } = pending;
    const step = nextStep(pending, session, Date.now());
    if (step === 'issue' && session !== undefined) {
      return res.redirect(303, await this.flow.complete(id, session));
    }
    if (step === 'login_required' || step === 'interaction_required') {
      return res.redirect(303, await this.flow.refuse(id, step));
    }
    const user = session && step === 'confirm' && (await this.users.findById(session.userId));
    if (user) {
      const title = `Continue to ${app.name} as ${user.email}?`;
      return res.render('confirm', { title, request: id, sid: session.sid, appName: app.name });
    }
    this.formPage(res, 'login', pending, { email: request.loginHint });
  }

  private formPage(
    res: Response,
    view: keyof typeof TITLES,
    pending: Pending | undefined,
    fields: {
      forActivity?: boolean;
      email?: string;
      failed?: boolean;
      error?: string;
      notice?: string;
    },
  ): void {
    const appName = pending?.app.name;
    res.render(view, { title: TITLES[view], request: pending?.id, appName, ...fields });
  }

  /** Checks the credentials and starts the session. Undefined, and logged, when either fails. */
  private async signIn(
    req: Request,
    res: Response,
    email: string | undefined,
    password: string,
  ): Promise<{ user: User; session: SsoSession } | undefined> {
    const first = await this.authenticate(email, password);
    if (first === undefined) return undefined;
    const started = await this.startSession(req, res, first);
    if (started !== undefined) return { user: first, session: started };
    // The account changed after its password was checked. It may be harmless (another login of the
    // same user upgraded the hash), so everything is checked again, once, as it is now.
    const second = await this.authenticate(email, password);
    if (second === undefined) return undefined;
    const session = await this.startSession(req, res, second);
    return session ? { user: second, session } : this.refuse('account_changed', second.id);
  }

  private refuse(reason: string, userId?: string): undefined {
    this.audit.warn({ action: 'login.failed', reason, userId });
  }

  /** The user, when the password is theirs. Every failure costs about the same time. */
  private async authenticate(
    email: string | undefined,
    password: string,
  ): Promise<User | undefined> {
    const user = await this.users.findByEmail(email);
    if (user === undefined) {
      await this.passwords.verifyDummy(password);
      return this.refuse('unknown_user');
    }
    const result = await this.passwords.verifyAndRehash(user.passwordHash, password);
    if (!result.ok) return this.refuse('wrong_password', user.id);
    if (user.disabled) return this.refuse('disabled', user.id);
    if (temporaryPasswordExpired(user)) return this.refuse('temporary_expired', user.id);
    const { newHash } = result;
    // Not stored: the hash that was verified is not the current one, and no session will start.
    const upgraded =
      newHash !== undefined && (await this.users.upgradeHash(user.id, user.passwordHash, newHash));
    return upgraded ? { ...user, passwordHash: newHash } : user;
  }

  /** Undefined when the account is not as `user` says any more. */
  private async startSession(
    req: Request,
    res: Response,
    user: Pick<User, 'id' | 'passwordHash' | 'mustChangePassword'>,
    afterPasswordChange = false,
  ): Promise<SsoSession | undefined> {
    try {
      const { cookieValue, session } = await this.sso.start(user.id, {
        passwordHash: user.passwordHash,
        previous: readSsoCookie(req, this.config),
        restricted: user.mustChangePassword,
        afterPasswordChange,
      });
      setSsoCookie(res, this.config, cookieValue);
      return session;
    } catch (error) {
      if (error instanceof SessionRefused) return undefined;
      throw error;
    }
  }

  /** The restricted session and its user, while the password that opened it is the current one. */
  private async restricted(
    req: Request,
  ): Promise<{ session: RestrictedSession; user: User } | undefined> {
    const session = await this.sso.findRestricted(readSsoCookie(req, this.config));
    const user = session && (await this.users.findById(session.userId));
    if (user === undefined || sha256Hex(user.passwordHash) !== session?.credentialHash) {
      return undefined;
    }
    return { session, user };
  }

  private async newPasswordProblem(user: User, password: string): Promise<string | undefined> {
    const problem = await passwordProblem(this.passwords, password);
    if (problem !== undefined) return problem;
    const same = await this.passwords.verify(user.passwordHash, password);
    return same ? 'Choose a password other than the temporary one.' : undefined;
  }

  /**
   * Also ends every session of the user, and starts a full one. Undefined when the temporary
   * password was replaced in the meantime.
   */
  private async replacePassword(
    req: Request,
    res: Response,
    { userId, sid, credentialHash }: RestrictedSession,
    password: string,
  ): Promise<SsoSession | undefined> {
    const passwordHash = await this.passwords.hash(password);
    const replaced = await this.users.replaceTemporaryPassword(
      userId,
      credentialHash,
      passwordHash,
      async client => {
        await this.sso.endAllForUser(userId, client);
        await recordEvent(client, { action: 'password.changed', actorId: userId, userId, sid });
      },
    );
    if (!replaced) return undefined;
    const changed = { id: userId, passwordHash, mustChangePassword: false };
    return this.startSession(req, res, changed, true);
  }

  /**
   * Where a form leads. `session` is what its user opened, or confirmed, with it; without one the
   * form was no use any more. Without a request, to `home`, an address in our code. With one, never a
   * redirect to /login: that may go on to the app, and browsers hold every redirect after a form to
   * `form-action`. A page of ours goes there instead. The request stays until then, so a form sent
   * twice gets there too.
   */
  private async finish(
    res: Response,
    pending: Pending | undefined,
    session?: SsoSession,
    home = '/login',
  ): Promise<void> {
    if (pending === undefined) return res.redirect(303, home);
    if (session !== undefined) await this.flow.confirm(pending.id, session);
    const next = withRequest('/login', pending.id); // an id that `REQUEST_ID` accepted
    const words = session
      ? { title: 'You are signed in', text: 'Taking you back to your app.' }
      : { title: 'Continue', text: 'Continue to sign in.' }; // the browser may have a session or not
    const link = { href: next, label: 'Continue' };
    res.status(200).render('message', { ...words, link, refresh: next });
  }
}
