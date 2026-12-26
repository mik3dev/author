import { Body, Controller, Get, Inject, Param, Post, Query, Req, Res } from '@nestjs/common';
import type { Response } from 'express';
import { type AppInputErrors, parseAppInput } from '../apps/app-input.js';
import { type AppRecord, AppsRepository } from '../apps/apps.repository.js';
import { AppChanged, AppsService } from '../apps/apps.service.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { logEvent } from '../events.js';
import { formField } from '../http/params.js';
import type { AdminRequest } from '../sso/admin.guard.js';
import {
  appView,
  EMPTY_FORM,
  formOf,
  type FormValues,
  problemsOf,
  typedValues,
  typeChoices,
} from './app-view.js';
import { consolePages, pushUrl } from './page.js';

const LIST = '/console/apps';
const render = consolePages('apps');
const pathOf = ({ clientId }: Pick<AppRecord, 'clientId'>): string => `${LIST}/${clientId}`;

// What a redirect may ask the detail page to say. Only these words: anything else in the address is
// ignored, and never printed.
const NOTICES = new Map([
  ['saved', 'Changes saved.'],
  ['enabled', 'App enabled.'],
  ['disabled', 'App disabled.'],
]);
const withNotice = (app: Pick<AppRecord, 'clientId'>, word: string): string =>
  `${pathOf(app)}?notice=${word}`;

/** Never names, URIs or secrets. */
const audit = ({ admin }: AdminRequest, action: string, clientId: string): void =>
  logEvent('admin.action', { action, clientId, adminId: admin.id });

interface DetailPage {
  title?: string;
  notice?: string;
  secret?: string;
  values?: FormValues;
  errors?: AppInputErrors;
  /** Since the edit form was opened. */
  changed?: boolean;
}

function newPage(res: Response, values: FormValues, errors: AppInputErrors = {}): void {
  const page = { title: 'New app', values, errors, problems: problemsOf(errors) };
  render(res, 'app-form', { ...page, types: typeChoices(values.type) });
}

/** The pages to manage the registered apps. Forms first: htmx only makes them smoother. */
@Controller('console/apps')
export class AppsController {
  constructor(
    private readonly apps: AppsRepository,
    private readonly service: AppsService,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'issuer'>,
  ) {}

  @Get()
  async list(@Res() res: Response): Promise<void> {
    const apps = (await this.apps.list()).map(appView);
    render(res, 'apps', { title: 'Apps', apps });
  }

  @Get('new')
  showNew(@Res() res: Response): void {
    newPage(res, EMPTY_FORM);
  }

  @Post()
  async create(
    @Req() req: AdminRequest,
    @Body() body: Record<string, unknown> = {},
    @Res() res: Response,
  ): Promise<void> {
    const parsed = parseAppInput(body);
    if (!parsed.ok) {
      return newPage(pushUrl(res.status(400), `${LIST}/new`), typedValues(body), parsed.errors);
    }
    const { app, secret } = await this.service.create(parsed.value);
    audit(req, 'app.create', app.clientId);
    const created = { title: 'App created', notice: 'App created.', secret };
    this.detailPage(pushUrl(res.status(201), pathOf(app)), app, created);
  }

  @Get(':id')
  async show(@Param('id') id: string, @Query() query: object, @Res() res: Response): Promise<void> {
    const notice = NOTICES.get(formField(query, 'notice') ?? '');
    this.detailPage(res, await this.service.existing(id), { notice });
  }

  /**
   * The address of a form post, asked for again: a reload or a return, without JavaScript to have put
   * another one in the address bar. Changes nothing.
   */
  @Get([':id/secret', ':id/delete'])
  async leave(@Param('id') id: string, @Res() res: Response): Promise<void> {
    res.redirect(303, pathOf(await this.service.existing(id)));
  }

  @Post(':id')
  async update(
    @Param('id') id: string,
    @Req() req: AdminRequest,
    @Body() body: Record<string, unknown> = {},
    @Res() res: Response,
  ): Promise<void> {
    const app = await this.service.existing(id);
    const parsed = parseAppInput(body);
    const values = { ...typedValues(body), type: app.type };
    const refuse = (status: number, current: AppRecord, why: DetailPage): void =>
      this.detailPage(pushUrl(res.status(status), pathOf(app)), current, { values, ...why });
    if (!parsed.ok) return refuse(400, app, { errors: parsed.errors });
    try {
      await this.service.update(app.clientId, parsed.value, values.settings);
    } catch (error) {
      if (!(error instanceof AppChanged)) throw error;
      return refuse(409, await this.service.existing(app.clientId), { changed: true });
    }
    audit(req, 'app.update', app.clientId);
    res.redirect(303, withNotice(app, 'saved'));
  }

  @Post(':id/secret')
  async regenerate(
    @Param('id') id: string,
    @Req() req: AdminRequest,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const app = await this.service.existing(id);
    // 200 and not the 201 that Nest gives a POST: nothing is created.
    const stay = pushUrl(res.status(200), pathOf(app));
    // A public app has no secret to ask about: the service refuses it.
    if (formField(body, 'confirm') === undefined && app.type !== 'public') {
      const page = { title: `Regenerate the secret of ${app.name}?`, app: appView(app) };
      return render(stay, 'app-secret', page);
    }
    const secret = await this.service.regenerateSecret(app.clientId);
    audit(req, 'app.secret', app.clientId);
    this.detailPage(stay, app, { title: 'New secret', secret });
  }

  @Post(':id/disable')
  disable(@Param('id') id: string, @Req() req: AdminRequest, @Res() res: Response) {
    return this.setDisabled(id, true, req, res);
  }

  @Post(':id/enable')
  enable(@Param('id') id: string, @Req() req: AdminRequest, @Res() res: Response) {
    return this.setDisabled(id, false, req, res);
  }

  @Post(':id/delete')
  async delete(
    @Param('id') id: string,
    @Req() req: AdminRequest,
    @Body() body: object = {},
    @Res() res: Response,
  ): Promise<void> {
    const app = await this.service.existing(id);
    if (formField(body, 'confirm') === undefined) {
      const page = { title: `Delete ${app.name}?`, app: appView(app) };
      return render(pushUrl(res.status(200), pathOf(app)), 'app-delete', page);
    }
    await this.service.delete(app.clientId);
    audit(req, 'app.delete', app.clientId);
    res.redirect(303, LIST);
  }

  private async setDisabled(
    id: string,
    disabled: boolean,
    req: AdminRequest,
    res: Response,
  ): Promise<void> {
    await this.service.setDisabled(id, disabled);
    audit(req, disabled ? 'app.disable' : 'app.enable', id);
    res.redirect(303, withNotice({ clientId: id }, disabled ? 'disabled' : 'enabled'));
  }

  /** With `secret`, the one page that ever shows it. */
  private detailPage(res: Response, app: AppRecord, page: DetailPage = {}): void {
    const { values = formOf(app), errors = {} } = page;
    const view = appView(app);
    render(res, 'app-detail', {
      title: app.name,
      ...page,
      values,
      errors,
      problems: problemsOf(errors),
      app: view,
      typeLabel: view.typeLabel,
      issuer: this.config.issuer,
    });
  }
}
