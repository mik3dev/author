import { Controller, HttpCode, Post, Req, UseFilters, UseGuards } from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import { Public } from '@mik3dev/nestjs-auth';
import type { Request } from 'express';
import type { AppRecord } from '../apps/apps.repository.js';
import { AppsService } from '../apps/apps.service.js';
import { parseClientAuth } from '../oauth/client-auth.js';
import { OAuthError } from '../oauth/errors.js';
import { AccessTokens } from '../tokens/known-audience.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import { TokenIssuer } from '../tokens/token-issuer.js';
import { CrossSite } from './csrf.guard.js';
import { OAuthErrorFilter } from './oauth-error.filter.js';
import { formParams } from './params.js';
import { TOKEN_LIMIT } from './token.controller.js';

function refuseOther(clientId: string, app: AppRecord): void {
  if (clientId === app.clientId) return;
  throw new OAuthError('invalid_grant', 'The token was issued to another client.');
}

/** Where apps give back a token that they do not need any more (RFC 7009). */
@Public()
@Controller('revoke')
@UseFilters(OAuthErrorFilter)
export class RevokeController {
  constructor(
    private readonly apps: AppsService,
    private readonly refreshTokens: PgRefreshTokenStore,
    private readonly accessTokens: AccessTokens,
    private readonly issuer: TokenIssuer,
  ) {}

  /** The `token_type_hint` is not read: looking for both kinds is one query and one signature. */
  @Post()
  @HttpCode(200)
  @CrossSite()
  @Throttle(TOKEN_LIMIT)
  @UseGuards(ThrottlerGuard)
  async revoke(@Req() req: Request): Promise<void> {
    const params = formParams(req);
    const app = await this.apps.authenticate(parseClientAuth(req.headers.authorization, params));
    const token = params.get('token');
    if (token === null) throw new OAuthError('invalid_request', 'The token is missing.');
    if (!(await this.revokeRefreshToken(token, app))) await this.revokeAccessToken(token, app);
  }

  /**
   * Whether it is a refresh token. Also a used or expired one ends its family. Not with the library's
   * `revokeSession`: it uses the token up first, and a used one would be logged as a replay.
   */
  private async revokeRefreshToken(token: string, app: AppRecord): Promise<boolean> {
    const stored = await this.refreshTokens.peek(token);
    if (stored === undefined) return false;
    refuseOther(stored.clientId, app);
    await this.issuer.revoke({ familyId: stored.familyId });
    return true;
  }

  /** Anything that is not a token of ours, or has expired, is done already (RFC 7009 2.2). */
  private async revokeAccessToken(token: string, app: AppRecord): Promise<void> {
    const claims = await this.accessTokens.verifyForRevocation(token);
    if (claims === undefined) return;
    refuseOther(claims.clientId, app);
    await this.issuer.revoke({ jti: claims.jti, accessExpiresAt: claims.expiresAtMs });
  }
}
