import { Controller, Get, Req, Res } from '@nestjs/common';
import type { Request, Response } from 'express';
import { AppsRepository } from '../apps/apps.repository.js';
import { AuditReader } from '../audit/audit.reader.js';
import { parseBefore, parseFilter } from '../audit/audit-filter.js';
import { queryOf } from '../http/params.js';
import { AccessFor } from '../sso/access.js';
import { UsersRepository } from '../users/users.repository.js';
import { AUDIT, eventViews, filterProblems, filterView, searchPath } from './audit-view.js';
import { consolePages } from './page.js';

const PAGE_SIZE = 50;
const render = consolePages('audit');

/** The page to search the events. */
@Controller(AUDIT)
export class AuditController {
  constructor(
    private readonly events: AuditReader,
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
    const [users, apps] = await Promise.all([this.users.list(), this.apps.list()]);
    const errors = parsed.ok ? {} : parsed.errors;
    render(res.status(parsed.ok ? 200 : 400), 'audit', {
      title: 'Audit',
      form: filterView(parsed.typed, errors, { users, apps }),
      problems: parsed.ok ? undefined : filterProblems(errors),
      events: eventViews(found.rows, apps),
      older: found.older && searchPath({ ...parsed.typed, before: found.older }),
    });
  }
}
