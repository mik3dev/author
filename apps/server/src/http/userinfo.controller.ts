import {
  type ArgumentsHost,
  Catch,
  Controller,
  type ExceptionFilter,
  Get,
  HttpCode,
  Post,
  Req,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import { fromBearerHeader, Public } from '@mik3dev/nestjs-auth';
import type { Request, Response } from 'express';
import { AccessTokens } from '../tokens/known-audience.js';
import { type User, UsersRepository } from '../users/users.repository.js';
import { CrossSite } from './csrf.guard.js';
import { TOKEN_LIMIT } from './token.controller.js';

interface UserInfo {
  sub: string;
  name?: string;
  email?: string;
  email_verified?: false;
}

/** A refusal as RFC 6750 3 wants it. */
class BearerError extends Error {
  constructor(
    readonly status: 401 | 403,
    readonly code: 'invalid_request' | 'invalid_token' | 'insufficient_scope',
    readonly challenge: string,
  ) {
    super(code);
  }
}

// The challenge names no error when there was no token: the client may not know that it needs one.
const noToken = (): BearerError => new BearerError(401, 'invalid_request', 'Bearer');
/** One answer for every token that is no good, so that it tells nothing about the token. */
const invalidToken = (): BearerError =>
  new BearerError(401, 'invalid_token', 'Bearer error="invalid_token"');
const needsOpenid = (): BearerError =>
  new BearerError(403, 'insufficient_scope', 'Bearer error="insufficient_scope", scope="openid"');

@Catch(BearerError)
class BearerErrorFilter implements ExceptionFilter<BearerError> {
  catch({ status, code, challenge }: BearerError, host: ArgumentsHost): void {
    const res = host.switchToHttp().getResponse<Response>();
    res.setHeader('WWW-Authenticate', challenge);
    res.status(status).json({ error: code });
  }
}

const userInfoOf = ({ id, name, email }: User, scope: readonly string[]): UserInfo => ({
  sub: id,
  ...(scope.includes('profile') && { name }),
  // Nobody verifies the addresses in v1.
  ...(scope.includes('email') && { email, email_verified: false }),
});

/** Who the user of an access token is, as they are now. */
@Public()
@Throttle(TOKEN_LIMIT)
@UseGuards(ThrottlerGuard)
@Controller('userinfo')
@UseFilters(BearerErrorFilter)
export class UserinfoController {
  constructor(
    private readonly accessTokens: AccessTokens,
    private readonly users: UsersRepository,
  ) {}

  @Get()
  get(@Req() req: Request): Promise<UserInfo> {
    return this.userInfo(req);
  }

  @Post()
  @HttpCode(200)
  @CrossSite()
  post(@Req() req: Request): Promise<UserInfo> {
    return this.userInfo(req);
  }

  private async userInfo(req: Request): Promise<UserInfo> {
    // Only the header: a query ends in logs, and a form is one more place to look at.
    const token = fromBearerHeader(req);
    if (token === undefined) throw noToken();
    const claims = await this.accessTokens.verify(token);
    if (claims === undefined) throw invalidToken();
    if (!claims.scope.includes('openid')) throw needsOpenid();
    const user = await this.users.findById(claims.subject);
    if (user === undefined || user.disabled) throw invalidToken();
    return userInfoOf(user, claims.scope);
  }
}
