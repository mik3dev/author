import { Controller, Get, Post, Redirect, Req, Res, UseGuards } from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import type { Response } from 'express';
import { AuditReader, type AuditRow } from '../audit/audit.reader.js';
import { parseBefore } from '../audit/audit-filter.js';
import { AuditExport, OWN_EXPORT_LIMIT } from '../audit/export.js';
import { ownView } from '../audit/own-view.js';
import { ownSentenceOf } from '../audit/sentences.js';
import { secondsView } from '../console/page.js';
import { PAGE_LIMIT, pageLimit } from '../http/page-limit.js';
import { queryOf } from '../http/params.js';
import { AccessFor, mayOpen } from '../sso/access.js';
import type { ViewerRequest } from '../sso/admin.guard.js';
import { ACTIVITY } from './paths.js';

const PAGE_SIZE = 50;

/** The sentence is made of the whole row, and the rest of what `ownView` leaves. */
function eventView(row: AuditRow) {
  const { at, ip } = ownView(row);
  return { time: secondsView(at), sentence: ownSentenceOf(row), ip };
}

/**
 * What everybody sees about themselves: the page, and the file. The user is the one of the session.
 * Nothing else of the request says whose events these are, and there are no filters to read.
 */
@Controller(ACTIVITY)
export class ActivityController {
  constructor(
    private readonly events: AuditReader,
    private readonly exports: AuditExport,
  ) {}

  @Get()
  @AccessFor('user')
  @Throttle(pageLimit('activity', PAGE_LIMIT))
  @UseGuards(ThrottlerGuard)
  async show(@Req() req: ViewerRequest, @Res() res: Response): Promise<void> {
    const { user } = req.viewer;
    const before = parseBefore(queryOf(req));
    const { rows, older } = await this.events.page({ ownOf: user.id }, PAGE_SIZE, before);
    res.render('activity', {
      ...{ title: 'Your activity', email: user.email, events: rows.map(eventView) },
      older: older && `${ACTIVITY}?before=${older}`,
      opensConsole: mayOpen(user, 'auditor'),
    });
  }

  /** The address of the form below, asked for again after an error: a reload or a return. */
  @Get('export')
  @AccessFor('user')
  @Redirect(ACTIVITY, 303)
  leave(): void {}

  @Post('export')
  @AccessFor('user')
  @Throttle(OWN_EXPORT_LIMIT)
  @UseGuards(ThrottlerGuard)
  async export(@Req() { viewer }: ViewerRequest, @Res() res: Response): Promise<void> {
    await this.exports.send(res, { ownOf: viewer.user.id }, viewer, ownView);
  }
}
