import { Body, Controller, Get, NotFoundException, Post, Res, UseGuards } from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import { Public } from '@mik3dev/nestjs-auth';
import type { Response } from 'express';
import { PAGE_LIMIT, pageLimit } from '../http/page-limit.js';
import { formField } from '../http/params.js';
import { type SetupErrors, type SetupForm, SetupService } from './setup.service.js';

interface SetupPage {
  name?: string;
  email?: string;
  errors?: SetupErrors;
}

const render = (res: Response, page: SetupPage): void =>
  res.render('setup', { title: 'Set up author', errors: {}, ...page });

@Public()
@Controller('setup')
export class SetupController {
  constructor(private readonly setup: SetupService) {}

  @Get()
  @Throttle(pageLimit('setup', PAGE_LIMIT))
  @UseGuards(ThrottlerGuard)
  async show(@Res() res: Response): Promise<void> {
    if (!(await this.setup.isOpen())) throw new NotFoundException();
    render(res, {});
  }

  @Post()
  @UseGuards(ThrottlerGuard)
  async submit(@Body() body: unknown, @Res() res: Response): Promise<void> {
    const form: SetupForm = {
      code: formField(body, 'code'),
      name: formField(body, 'name'),
      email: formField(body, 'email'),
      password: formField(body, 'password'),
    };
    const outcome = await this.setup.submit(form);
    // Most likely the same form sent twice, and the first one created the administrator.
    if (outcome.status === 'closed') return res.redirect(303, '/login');
    if (outcome.status === 'created') return res.redirect(303, '/login?notice=admin-created');
    // Never the password or the code.
    render(res.status(400), { name: form.name, email: form.email, errors: outcome.errors });
  }
}
