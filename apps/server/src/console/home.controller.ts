import { Controller, Get, Req, Res } from '@nestjs/common';
import type { Response } from 'express';
import { AccessFor } from '../sso/access.js';
import type { ViewerRequest } from '../sso/admin.guard.js';

@Controller('console')
export class HomeController {
  /** The first page of each role. */
  @Get()
  @AccessFor('auditor')
  home(@Req() { viewer }: ViewerRequest, @Res() res: Response): void {
    res.redirect(303, viewer.user.isAdmin ? '/console/apps' : '/console/audit');
  }
}
