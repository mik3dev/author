import {
  Controller,
  Get,
  Post,
  Redirect,
  Req,
  Res,
  UnsupportedMediaTypeException,
  UseGuards,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import type { Request, Response } from 'express';
import { AppsRepository } from '../apps/apps.repository.js';
import { AuditReader, type AuditRow } from '../audit/audit.reader.js';
import { parseBefore, parseFilter } from '../audit/audit-filter.js';
import { AuditExport, EXPORT_LIMIT } from '../audit/export.js';
import { queryOf } from '../http/params.js';
import { AccessFor } from '../sso/access.js';
import type { ViewerRequest } from '../sso/admin.guard.js';
import { UsersRepository } from '../users/users.repository.js';
import { AUDIT, eventViews, filterProblems, filterView, searchPath } from './audit-view.js';
import { consolePages } from './page.js';

const PAGE_SIZE = 50;
const render = consolePages('audit');

/** The page to search the events, and the file with those that it finds. */
@Controller(AUDIT)
export class AuditController {
  constructor(
    private readonly events: AuditReader,
    private readonly exports: AuditExport,
    private readonly users: UsersRepository,
    private readonly apps: AppsRepository,
  ) {}

  @Get()
  @AccessFor('auditor')
  async search(@Req() req: Request, @Res() res: Response): Promise<void> {
    const query = queryOf(req);
    const parsed = parseFilter(query);
    const before = parseBefore(query);
    // Before the lists: an app that is made in between would look deleted in its own event.
    const found = parsed.ok
      ? await this.events.page(parsed.filter, PAGE_SIZE, before)
      : { rows: [], older: undefined };
    await this.page(res, parsed, found);
  }

  /** The address of the form below, asked for again after an error: a reload or a return. */
  @Get('export')
  @AccessFor('auditor')
  @Redirect(AUDIT, 303)
  leave(): void {}

  @Post('export')
  @AccessFor('auditor')
  @Throttle(EXPORT_LIMIT)
  @UseGuards(ThrottlerGuard)
  async export(@Req() req: ViewerRequest, @Res() res: Response): Promise<void> {
    // The parser refuses a form with too many fields, but what is not a form it leaves unread: the
    // filters in it would be lost, and the file would have everything.
    if (req.is('application/x-www-form-urlencoded') === false) {
      throw new UnsupportedMediaTypeException();
    }
    const parsed = parseFilter((req.body ?? {}) as object);
    if (!parsed.ok) return this.page(res, parsed, { rows: [] });
    await this.exports.send(res, parsed.filter, req.viewer);
  }

  private async page(
    res: Response,
    parsed: ReturnType<typeof parseFilter>,
    found: { rows: AuditRow[]; older?: string },
  ): Promise<void> {
    const [users, apps] = await Promise.all([this.users.list(), this.apps.list()]);
    const errors = parsed.ok ? {} : parsed.errors;
    render(res.status(parsed.ok ? 200 : 400), 'audit', {
      title: 'Audit',
      // What the export sends: the filters of this search, and not what is typed after it.
      searched: parsed.ok ? Object.entries(parsed.typed) : undefined,
      form: filterView(parsed.typed, errors, { users, apps }),
      problems: parsed.ok ? undefined : filterProblems(errors),
      events: eventViews(found.rows, { users, apps }),
      older: found.older && searchPath({ ...parsed.typed, before: found.older }),
    });
  }
}
