import {
  BadRequestException,
  Body,
  Controller,
  Get,
  Inject,
  Param,
  Post,
  Query,
  Req,
  Res,
} from '@nestjs/common';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import type { Response } from 'express';
import type { PoolClient } from 'pg';
import type { Action } from '../audit/audit-event.js';
import { recordEvent } from '../audit/record.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { PageException } from '../http/error-pages.filter.js';
import { formField } from '../http/params.js';
import { newOpaque } from '../opaque.js';
import { AccessFor } from '../sso/access.js';
import { actorOf, type ViewerRequest } from '../sso/admin.guard.js';
import { setSsoCookie } from '../sso/cookie.js';
import { type KeptSession, SsoService } from '../sso/sso.service.js';
import { type User, UsersRepository } from '../users/users.repository.js';
import { consolePages, pushUrl } from './page.js';
import {
  EMAIL_IN_USE,
  EMAIL_IN_USE_LEAD,
  EMPTY_USER,
  parseUser,
  typedUser,
  type UserErrors,
  type UserForm,
  userProblems,
  userView,
} from './user-view.js';

const LIST = '/console/users';
const render = consolePages('users');
const pathOf = ({ id }: Pick<User, 'id'>): string => `${LIST}/${id}`;
// 59 characters at most with the library's word list; 7 words could pass the limit of 64.
const PASSPHRASE = { words: 6 };

// What a redirect may ask the detail page to say. Only these words: anything else in the address is
// ignored, and never printed.
const NOTICES = new Map([
  ['enabled', 'User enabled.'],
  ['disabled', 'User disabled. Their sessions were closed.'],
  ['sessions', 'Sessions closed.'],
  ['granted', 'They are an administrator now.'],
  ['revoked', 'They are not an administrator any more.'],
  ['auditor-granted', 'They are an auditor now.'],
  ['auditor-revoked', 'They are not an auditor any more.'],
]);

/** The value of the admin form's button, and what it does. */
const ADMIN = new Map<string, { isAdmin: boolean; action: Action; notice: string }>([
  ['grant', { isAdmin: true, action: 'user.grant-admin', notice: 'granted' }],
  ['revoke', { isAdmin: false, action: 'user.revoke-admin', notice: 'revoked' }],
]);

/** The same for the form that makes auditors. */
const AUDITOR = new Map<string, { isAuditor: boolean; action: Action; notice: string }>([
  ['grant', { isAuditor: true, action: 'user.grant-auditor', notice: 'auditor-granted' }],
  ['revoke', { isAuditor: false, action: 'user.revoke-auditor', notice: 'auditor-revoked' }],
]);

/**
 * The event of a change, in its transaction. Never emails, names or passwords. `unchanged`: there was
 * nothing to change, and the event says so.
 */
const record = (
  client: PoolClient,
  req: ViewerRequest,
  action: Action,
  { id }: Pick<User, 'id'>,
  unchanged = false,
): Promise<void> => {
  const details = unchanged ? { unchanged } : undefined;
  return recordEvent(client, { ...actorOf(req), action, userId: id, details });
};

function newPage(
  res: Response,
  values: UserForm,
  errors: UserErrors = {},
  lead = 'The user was not created.',
): void {
  const page = { title: 'New user', values, errors, lead, problems: userProblems(errors) };
  render(res, 'user-form', page);
}

/** With `password`, the one page that ever shows it. */
function detailPage(
  res: Response,
  req: ViewerRequest,
  user: User,
  page: { title?: string; notice?: string; refusal?: string; password?: string } = {},
): void {
  const self = user.id === req.viewer.user.id;
  render(res, 'user-detail', { title: user.name, ...page, self, user: userView(user) });
}

/** The pages to manage the users. Forms first: htmx only makes them smoother. */
@Controller('console/users')
export class UsersController {
  constructor(
    private readonly users: UsersRepository,
    private readonly sso: SsoService,
    private readonly passwords: PasswordService,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'secureCookies'>,
  ) {}

  @Get()
  @AccessFor('auditor')
  async list(@Res() res: Response): Promise<void> {
    const users = (await this.users.list()).map(userView);
    render(res, 'users', { title: 'Users', users });
  }

  @Get('new')
  showNew(@Res() res: Response): void {
    newPage(res, EMPTY_USER);
  }

  @Post()
  async create(
    @Req() req: ViewerRequest,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const typed = typedUser(body);
    const refuse = (status: number, errors: UserErrors, lead?: string): void =>
      newPage(pushUrl(res.status(status), `${LIST}/new`), typed, errors, lead);
    const parsed = parseUser(typed);
    if (!parsed.ok) return refuse(400, parsed.errors);
    const { password, passwordHash } = await this.temporaryPassword();
    const input = { ...parsed.value, passwordHash, isAdmin: false, mustChangePassword: true };
    const user = await this.users.create(input, (client, created) =>
      record(client, req, 'user.create', created),
    );
    if (user === 'duplicate') return refuse(409, EMAIL_IN_USE, EMAIL_IN_USE_LEAD);
    const page = { title: 'User created', notice: 'User created.', password };
    detailPage(pushUrl(res.status(201), pathOf(user)), req, user, page);
  }

  @Get(':id')
  @AccessFor('auditor')
  async show(
    @Param('id') id: string,
    @Req() req: ViewerRequest,
    @Query() query: object,
    @Res() res: Response,
  ): Promise<void> {
    const notice = NOTICES.get(formField(query, 'notice') ?? '');
    detailPage(res, req, await this.existing(id), { notice });
  }

  /**
   * The address of a form post, asked for again: a reload or a return, without JavaScript to have put
   * another one in the address bar. Changes nothing.
   */
  @Get([
    ...[':id/disable', ':id/enable', ':id/reset-password', ':id/end-sessions'],
    ...[':id/admin', ':id/auditor'],
  ])
  async leave(@Param('id') id: string, @Res() res: Response): Promise<void> {
    res.redirect(303, pathOf(await this.existing(id)));
  }

  @Post(':id/disable')
  async disable(
    @Param('id') id: string,
    @Req() req: ViewerRequest,
    @Res() res: Response,
  ): Promise<void> {
    const user = await this.existing(id);
    const done = await this.users.setDisabled(user.id, true, async (client, unchanged) => {
      await this.sso.endAllForUser(user.id, client);
      await record(client, req, 'user.disable', user, unchanged);
    });
    if (done === 'last-admin') return this.refuse(res, req, user, 'be disabled');
    res.redirect(303, `${pathOf(user)}?notice=disabled`);
  }

  @Post(':id/enable')
  async enable(
    @Param('id') id: string,
    @Req() req: ViewerRequest,
    @Res() res: Response,
  ): Promise<void> {
    const user = await this.existing(id);
    await this.users.setDisabled(user.id, false, (client, unchanged) =>
      record(client, req, 'user.enable', user, unchanged),
    );
    res.redirect(303, `${pathOf(user)}?notice=enabled`);
  }

  @Post(':id/reset-password')
  async resetPassword(
    @Param('id') id: string,
    @Req() req: ViewerRequest,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const user = await this.existing(id);
    const stay = pushUrl(res.status(200), pathOf(user));
    if (formField(body, 'confirm') === undefined) {
      const title = `Reset the password of ${user.name}?`;
      const page = { title, self: user.id === req.viewer.user.id, user: userView(user) };
      return render(stay, 'user-reset', page);
    }
    const { password, passwordHash } = await this.temporaryPassword();
    const { viewer } = req;
    // One's own session stays, with a new cookie: if this answer is lost, another reset repairs it.
    const kept: KeptSession | undefined =
      user.id === viewer.user.id
        ? { sid: viewer.sid, cookieValue: viewer.cookie, newCookieValue: newOpaque() }
        : undefined;
    const also = async (client: PoolClient): Promise<void> => {
      await this.sso.endAllForUser(user.id, client, kept);
      await record(client, req, 'user.reset-password', user);
    };
    const changed = await this.users.resetPassword(user.id, user.passwordHash, passwordHash, also);
    if (changed === undefined) {
      const current = await this.existing(user.id);
      const refusal = `The password of ${current.name} was changed meanwhile, so nothing was done. Try again.`;
      return detailPage(res.status(409), req, current, { refusal });
    }
    if (kept !== undefined) setSsoCookie(res, this.config, kept.newCookieValue);
    detailPage(stay, req, changed, { title: 'Temporary password', password });
  }

  @Post(':id/end-sessions')
  async endSessions(
    @Param('id') id: string,
    @Req() req: ViewerRequest,
    @Res() res: Response,
  ): Promise<void> {
    const user = await this.existing(id);
    await this.sso.endAllBy(user.id, actorOf(req));
    res.redirect(303, `${pathOf(user)}?notice=sessions`);
  }

  @Post(':id/admin')
  async setAdmin(
    @Param('id') id: string,
    @Req() req: ViewerRequest,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const user = await this.existing(id);
    const change = ADMIN.get(formField(body, 'admin') ?? '');
    if (change === undefined) throw new BadRequestException();
    const done = await this.users.setAdmin(user.id, change.isAdmin, (client, unchanged) =>
      record(client, req, change.action, user, unchanged),
    );
    if (done === 'last-admin') return this.refuse(res, req, user, 'stop being an administrator');
    // This page is closed to them now. The sign-in page says that they are still signed in, or leads
    // who is an auditor too to what they may open.
    if (!change.isAdmin && user.id === req.viewer.user.id) return res.redirect(303, '/login');
    res.redirect(303, `${pathOf(user)}?notice=${change.notice}`);
  }

  @Post(':id/auditor')
  async setAuditor(
    @Param('id') id: string,
    @Req() req: ViewerRequest,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const user = await this.existing(id);
    const change = AUDITOR.get(formField(body, 'auditor') ?? '');
    if (change === undefined) throw new BadRequestException();
    await this.users.setAuditor(user.id, change.isAuditor, (client, unchanged) =>
      record(client, req, change.action, user, unchanged),
    );
    res.redirect(303, `${pathOf(user)}?notice=${change.notice}`);
  }

  private async existing(id: string): Promise<User> {
    const user = await this.users.findById(id);
    if (user !== undefined) return user;
    throw new PageException(404, {
      title: 'User not found',
      text: 'There is no such user. Go back to the list of users.',
    });
  }

  private async temporaryPassword(): Promise<{ password: string; passwordHash: string }> {
    const password = this.passwords.generatePassphrase(PASSPHRASE);
    return { password, passwordHash: await this.passwords.hash(password) };
  }

  private refuse(res: Response, req: ViewerRequest, user: User, what: string): void {
    const refusal = `${user.name} is the only administrator who can sign in, so they cannot ${what}. Make somebody else an administrator first.`;
    detailPage(pushUrl(res.status(409), pathOf(user)), req, user, { refusal });
  }
}
