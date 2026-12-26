import { Body, Controller, Get, Inject, Post, Query, Req, Res, UseGuards } from '@nestjs/common';
import { Throttle } from '@nestjs/throttler';
import { Public } from '@mik3dev/nestjs-auth';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import type { Request, Response } from 'express';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { logEvent } from '../events.js';
import { PageException } from '../http/error-pages.filter.js';
import { formField } from '../http/params.js';
import { readSsoCookie, setSsoCookie } from '../sso/cookie.js';
import { SessionRefused, SsoService } from '../sso/sso.service.js';
import { passwordProblem } from '../users/passwords.js';
import { type User, UsersRepository } from '../users/users.repository.js';
import {
  LOGIN_IP_LIMIT,
  LoginThrottlerGuard,
  PasswordChangeThrottlerGuard,
} from './login-throttler.guard.js';

// 32 random bytes in base64url, like every opaque value of this server.
const REQUEST_ID = /^[A-Za-z0-9_-]{43}$/;

const startAgain = (): PageException =>
  new PageException(400, {
    title: 'Start again from your app',
    text: 'This sign-in is no longer valid: it was already used, or it took too long.',
  });

/** The authorization request that the login belongs to, if any. */
function requestIdOf(params: object): string | undefined {
  if (!Object.hasOwn(params, 'request')) return undefined;
  const id = formField(params, 'request');
  if (id === undefined || !REQUEST_ID.test(id)) throw startAgain();
  return id;
}

const withRequest = (path: string, request: string | undefined): string =>
  request === undefined ? path : `${path}?request=${request}`;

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
    @Inject(SERVER_CONFIG) private readonly config: ServerConfig,
  ) {}

  @Get()
  async show(@Req() req: Request, @Query() query: object, @Res() res: Response): Promise<void> {
    // ponytail: no authorization request is ever stored yet, so none is known. The authorization
    // flow replaces this line and the one in `finish`.
    if (requestIdOf(query) !== undefined) throw startAgain();
    const session = await this.sso.find(readSsoCookie(req, this.config));
    const user = session && (await this.users.findById(session.userId));
    if (user === undefined) return res.render('login', { title: 'Sign in' });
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
    const request = requestIdOf(body);
    const email = formField(body, 'email');
    const user = await this.authenticate(email, formField(body, 'password') ?? '');
    if (user === undefined || !(await this.startSession(req, res, user))) {
      return res.status(401).render('login', { title: 'Sign in', email, request, failed: true });
    }
    logEvent('login.succeeded', { userId: user.id });
    if (user.mustChangePassword) return res.redirect(303, withRequest('/login/password', request));
    this.finish(res, user, request);
  }

  @Get('password')
  async showPassword(
    @Req() req: Request,
    @Query() query: object,
    @Res() res: Response,
  ): Promise<void> {
    const request = requestIdOf(query);
    const user = await this.restrictedUser(req);
    if (user === undefined) return res.redirect(303, withRequest('/login', request));
    this.passwordPage(res, user, { request });
  }

  @Post('password')
  @UseGuards(PasswordChangeThrottlerGuard)
  async changePassword(
    @Req() req: Request,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const request = requestIdOf(body);
    const user = await this.restrictedUser(req);
    if (user === undefined) return res.redirect(303, withRequest('/login', request));
    const password = formField(body, 'password') ?? '';
    const error = await this.newPasswordProblem(user, password);
    if (error !== undefined) return this.passwordPage(res.status(400), user, { request, error });
    if (!(await this.replacePassword(req, res, user, password))) {
      return res.redirect(303, withRequest('/login', request));
    }
    this.finish(res, user, request);
  }

  private passwordPage(
    res: Response,
    { email }: User,
    page: { request?: string; error?: string },
  ): void {
    res.render('change-password', { title: 'Choose a new password', email, ...page });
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
    if (result.newHash !== undefined) {
      await this.users.upgradeHash(user.id, user.passwordHash, result.newHash);
    }
    return user;
  }

  /** False when the account changed after its password was checked. */
  private async startSession(req: Request, res: Response, user: User): Promise<boolean> {
    try {
      const { cookieValue } = await this.sso.start(user.id, {
        previous: readSsoCookie(req, this.config),
        restricted: user.mustChangePassword,
      });
      setSsoCookie(res, this.config, cookieValue);
      return true;
    } catch (error) {
      if (!(error instanceof SessionRefused)) throw error;
      refuse('account_changed', user.id);
      return false;
    }
  }

  private async restrictedUser(req: Request): Promise<User | undefined> {
    const session = await this.sso.findRestricted(readSsoCookie(req, this.config));
    return session && this.users.findById(session.userId);
  }

  private async newPasswordProblem(user: User, password: string): Promise<string | undefined> {
    const problem = await passwordProblem(this.passwords, password);
    if (problem !== undefined) return problem;
    const same = await this.passwords.verify(user.passwordHash, password);
    return same ? 'Choose a password other than the temporary one.' : undefined;
  }

  /** Also ends every session of the user, and starts a full one. */
  private async replacePassword(
    req: Request,
    res: Response,
    user: User,
    password: string,
  ): Promise<boolean> {
    const hash = await this.passwords.hash(password);
    const replaced = await this.users.replaceTemporaryPassword(user.id, user.passwordHash, hash);
    if (!replaced) return false;
    await this.sso.endAllForUser(user.id);
    return this.startSession(req, res, { ...user, mustChangePassword: false });
  }

  /** Where a user who just signed in goes. */
  private finish(res: Response, user: User, request: string | undefined): void {
    if (request !== undefined) throw startAgain();
    res.redirect(303, user.isAdmin ? '/console' : '/login');
  }
}
