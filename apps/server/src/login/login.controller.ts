import { Body, Controller, Get, Inject, Post, Query, Req, Res, UseGuards } from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { Public } from '@mik3dev/nestjs-auth';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import type { Request, Response } from 'express';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { logEvent } from '../events.js';
import { formField } from '../http/params.js';
import { setFormTargets } from '../http/security-headers.js';
import { nextStep } from '../oauth/authorize-request.js';
import { sha256Hex } from '../opaque.js';
import { readSsoCookie, setSsoCookie } from '../sso/cookie.js';
import {
  type RestrictedSession,
  SessionRefused,
  type SsoSession,
  SsoService,
} from '../sso/sso.service.js';
import { passwordProblem } from '../users/passwords.js';
import { type User, UsersRepository } from '../users/users.repository.js';
import {
  AuthorizationFlow,
  type PendingRequest,
  startAgain,
  withRequest,
} from './authorization-flow.js';
import {
  LOGIN_IP_LIMIT,
  LoginThrottlerGuard,
  PasswordChangeThrottlerGuard,
} from './login-throttler.guard.js';

const TITLES = { login: 'Sign in', 'change-password': 'Choose a new password' } as const;
// 32 random bytes in base64url, like every opaque value of this server.
const REQUEST_ID = /^[A-Za-z0-9_-]{43}$/;

/** The authorization request that a login belongs to. */
type Pending = PendingRequest & { id: string };

/** Who just signed in, and the session that this started. */
interface SignedIn {
  user: User;
  session: SsoSession;
}

function requestIdOf(params: object): string | undefined {
  if (!Object.hasOwn(params, 'request')) return undefined;
  const id = formField(params, 'request');
  if (id === undefined || !REQUEST_ID.test(id)) throw startAgain();
  return id;
}

function refuse(reason: string, userId?: string): undefined {
  logEvent('login.failed', { reason, ...(userId !== undefined && { userId }) });
}

@Public()
@Throttle(LOGIN_IP_LIMIT)
@Controller('login')
export class LoginController {
  constructor(
    private readonly users: UsersRepository,
    private readonly passwords: PasswordService,
    private readonly sso: SsoService,
    private readonly flow: AuthorizationFlow,
    @Inject(SERVER_CONFIG) private readonly config: ServerConfig,
  ) {}

  @Get()
  async show(@Req() req: Request, @Query() query: object, @Res() res: Response): Promise<void> {
    const pending = await this.pendingOf(query);
    const session = await this.sso.find(readSsoCookie(req, this.config));
    if (pending !== undefined) return this.resume(res, pending, session);
    const user = session && (await this.users.findById(session.userId));
    if (user === undefined) return this.formPage(res, 'login', undefined, {});
    if (user.isAdmin) return res.redirect(303, '/console');
    res.render('message', {
      title: 'You are signed in',
      text: 'You can close this page, or go back to your app.',
    });
  }

  @Post()
  @UseGuards(LoginThrottlerGuard)
  async submit(
    @Req() req: Request,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const pending = await this.pendingOf(body); // before the password: it may be no use any more
    const email = formField(body, 'email');
    const signedIn = await this.signIn(req, res, email, formField(body, 'password') ?? '');
    if (signedIn === undefined) {
      return this.formPage(res.status(401), 'login', pending, { email, failed: true });
    }
    const { user } = signedIn;
    logEvent('login.succeeded', { userId: user.id });
    if (user.mustChangePassword) {
      return res.redirect(303, withRequest('/login/password', pending?.id));
    }
    await this.finish(res, signedIn, pending);
  }

  @Get('password')
  async showPassword(
    @Req() req: Request,
    @Query() query: object,
    @Res() res: Response,
  ): Promise<void> {
    const pending = await this.pendingOf(query);
    const found = await this.restricted(req);
    if (found === undefined) return res.redirect(303, withRequest('/login', pending?.id));
    this.formPage(res, 'change-password', pending, { email: found.user.email });
  }

  @Post('password')
  @UseGuards(PasswordChangeThrottlerGuard)
  async changePassword(
    @Req() req: Request,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const pending = await this.pendingOf(body);
    const found = await this.restricted(req);
    if (found === undefined) return res.redirect(303, withRequest('/login', pending?.id));
    const { user, session } = found;
    const password = formField(body, 'password') ?? '';
    const error = await this.newPasswordProblem(user, password);
    if (error !== undefined) {
      const { email } = user;
      return this.formPage(res.status(400), 'change-password', pending, { email, error });
    }
    const started = await this.replacePassword(req, res, session, password);
    if (started === undefined) return res.redirect(303, withRequest('/login', pending?.id));
    await this.finish(res, { user, session: started }, pending);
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
    const { id, request, createdAtMs } = pending;
    const step = nextStep(request, createdAtMs, session, Date.now());
    if (step === 'issue' && session !== undefined) {
      return res.redirect(303, await this.flow.complete(id, session));
    }
    if (step === 'login_required') return res.redirect(303, await this.flow.refuse(id, step));
    this.formPage(res, 'login', pending, { email: request.loginHint });
  }

  /** A page whose form may end at the app that made the request. */
  private formPage(
    res: Response,
    view: keyof typeof TITLES,
    pending: Pending | undefined,
    fields: { email?: string; failed?: boolean; error?: string },
  ): void {
    if (pending !== undefined) setFormTargets(res, pending.request.redirectUri);
    res.render(view, { title: TITLES[view], request: pending?.id, ...fields });
  }

  /** Checks the credentials and starts the session. Undefined, and logged, when either fails. */
  private async signIn(
    req: Request,
    res: Response,
    email: string | undefined,
    password: string,
  ): Promise<SignedIn | undefined> {
    const first = await this.authenticate(email, password);
    if (first === undefined) return undefined;
    const session = await this.startSession(req, res, first);
    if (session !== undefined) return { user: first, session };
    // The account changed after its password was checked. It may be harmless (another login of the
    // same user upgraded the hash), so everything is checked again, once, as it is now.
    const second = await this.authenticate(email, password);
    if (second === undefined) return undefined;
    const retried = await this.startSession(req, res, second);
    return retried ? { user: second, session: retried } : refuse('account_changed', second.id);
  }

  /** The user, when the password is theirs. Every failure costs about the same time. */
  private async authenticate(
    email: string | undefined,
    password: string,
  ): Promise<User | undefined> {
    const user = await this.users.findByEmail(email);
    if (user === undefined) {
      await this.passwords.verifyDummy(password);
      return refuse('unknown_user');
    }
    const result = await this.passwords.verifyAndRehash(user.passwordHash, password);
    if (!result.ok) return refuse('wrong_password', user.id);
    if (user.disabled) return refuse('disabled', user.id);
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
  ): Promise<SsoSession | undefined> {
    try {
      const { cookieValue, session } = await this.sso.start(user.id, {
        passwordHash: user.passwordHash,
        previous: readSsoCookie(req, this.config),
        restricted: user.mustChangePassword,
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
    { userId, credentialHash }: RestrictedSession,
    password: string,
  ): Promise<SsoSession | undefined> {
    const passwordHash = await this.passwords.hash(password);
    if (!(await this.users.replaceTemporaryPassword(userId, credentialHash, passwordHash))) {
      return undefined;
    }
    logEvent('password.changed', { userId });
    await this.sso.endAllForUser(userId);
    return this.startSession(req, res, { id: userId, passwordHash, mustChangePassword: false });
  }

  /** Where a user who just signed in goes. */
  private async finish(
    res: Response,
    { user, session }: SignedIn,
    pending: Pending | undefined,
  ): Promise<void> {
    if (pending === undefined) return res.redirect(303, user.isAdmin ? '/console' : '/login');
    // Without asking `nextStep` again: this login was made for the request, and with a small max_age
    // it may be "too old" already.
    res.redirect(303, await this.flow.complete(pending.id, session));
  }
}
