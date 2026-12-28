import {
  Controller,
  type ExecutionContext,
  Get,
  Inject,
  Post,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import { Public } from '@mik3dev/nestjs-auth';
import type { Request, Response } from 'express';
import { AppsRepository } from '../apps/apps.repository.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { AuthorizationFlow, withRequest } from '../login/authorization-flow.js';
import { authorizationResponseUrl, validateAuthorizeRequest } from '../oauth/authorize-request.js';
import type { OAuthClient } from '../oauth/client.js';
import { CrossSite } from './csrf.guard.js';
import { PageException } from './error-pages.filter.js';
import { paramsOf } from './params.js';

/**
 * Whether a browser asks without anybody going there: for an image, a frame or a script's request
 * inside a page, or for a page that it prefetches. Such a page may be anybody's. Clients that are no
 * browser do not say.
 */
function isEmbedded(context: ExecutionContext): boolean {
  const { headers } = context.switchToHttp().getRequest<Request>();
  const destination = headers['sec-fetch-dest'];
  if (headers['sec-purpose'] !== undefined) return true; // the destination of a prefetch is `document`
  return destination !== undefined && destination !== 'document';
}

// Per address, because every request stores a row. One budget for both methods: the default key has
// the name of the handler. And another for embedded requests, or a page of 60 images pointing here
// would keep everybody at the address of its reader from signing in. They are not refused: an app
// that asks with `prompt=none` in a hidden frame gets its `login_required` that way.
const AUTHORIZE_LIMIT = {
  default: {
    limit: 60,
    ttl: 60_000,
    generateKey: (context: ExecutionContext, address: string) =>
      `authorize-${isEmbedded(context) ? 'embedded-' : ''}${address}`,
  },
};

/**
 * Where apps send browsers to sign in. It never looks at the session: a POST from another site does
 * not carry its cookie, so the login page does.
 */
@Public()
@Throttle(AUTHORIZE_LIMIT)
@UseGuards(ThrottlerGuard)
@Controller('authorize')
export class AuthorizeController {
  constructor(
    private readonly apps: AppsRepository,
    private readonly flow: AuthorizationFlow,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'issuer'>,
  ) {}

  @Get()
  get(@Req() req: Request, @Res() res: Response): Promise<void> {
    return this.authorize(req, res);
  }

  @Post()
  @CrossSite()
  post(@Req() req: Request, @Res() res: Response): Promise<void> {
    return this.authorize(req, res);
  }

  private async authorize(req: Request, res: Response): Promise<void> {
    const params = paramsOf(req);
    const outcome = validateAuthorizeRequest(params, await this.clientOf(params));
    switch (outcome.kind) {
      case 'page':
        throw new PageException(400, {
          title: 'This app cannot sign you in',
          text: outcome.error.description,
        });
      case 'redirect': {
        const { redirectUri, state, error } = outcome;
        const answer = { error: error.code, error_description: error.description, state };
        return res.redirect(303, authorizationResponseUrl(redirectUri, this.config.issuer, answer));
      }
      case 'ok':
        return res.redirect(303, withRequest('/login', await this.flow.save(outcome.request)));
    }
  }

  private async clientOf(params: URLSearchParams): Promise<OAuthClient | undefined> {
    // An empty value counts as omitted, as in the validator.
    const id = params.getAll('client_id').find(value => value !== '');
    return id === undefined ? undefined : this.apps.findForSignIn(id);
  }
}
