import {
  Controller,
  type ExecutionContext,
  HttpCode,
  Post,
  Req,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import { Throttle, ThrottlerGuard } from '@nestjs/throttler';
import { Public } from '@mik3dev/nestjs-auth';
import type { Request, Response } from 'express';
import type { AppRecord } from '../apps/apps.repository.js';
import { AppsService } from '../apps/apps.service.js';
import { AuditLog } from '../audit/audit-log.js';
import { AuthorizationFlow } from '../login/authorization-flow.js';
import { parseClientAuth } from '../oauth/client-auth.js';
import { OAuthError } from '../oauth/errors.js';
import { checkResource } from '../oauth/params.js';
import { verifyPkce } from '../oauth/pkce.js';
import { resolveScope } from '../oauth/scope.js';
import { type CodeGrant, CodeStore, type LinkedTokens } from '../tokens/code-store.js';
import { type IssuedTokens, TokenIssuer, type UserGrant } from '../tokens/token-issuer.js';
import { isForeignPage } from './cors.js';
import { CrossSite } from './csrf.guard.js';
import { OAuthErrorFilter } from './oauth-error.filter.js';
import { formParams } from './params.js';

/** The body of RFC 6749 5.1. */
interface TokenResponse {
  access_token: string;
  token_type: 'Bearer';
  expires_in: number;
  /** Left out when it is empty: the token of a service may have none. */
  scope?: string;
  refresh_token?: string;
  id_token?: string;
}

// Per address and endpoint: the backend of an app sends the refreshes of all its users from one. And
// one budget more for the pages of all other sites, which can send requests without being allowed to
// read the answers: any of them would keep the apps of its reader from getting tokens.
export const TOKEN_LIMIT = {
  default: {
    limit: 1200,
    ttl: 60_000,
    generateKey: (context: ExecutionContext, address: string) => {
      const http = context.switchToHttp();
      const isForeign = isForeignPage(http.getRequest<Request>(), http.getResponse<Response>());
      return `${context.getClass().name}-${isForeign ? 'foreign-' : ''}${address}`;
    },
  },
};

/** One answer for every code that is no good, so that it tells nothing about the code. */
const invalidGrant = (): OAuthError =>
  new OAuthError('invalid_grant', 'The code is not valid for this request.');

/** For the grants that stand for a user. */
function refuseService({ type }: AppRecord): void {
  if (type === 'service') {
    throw new OAuthError('unauthorized_client', 'This application cannot sign users in.');
  }
}

const userGrantOf = ({ userId, ...grant }: CodeGrant): UserGrant => ({ ...grant, subject: userId });

const responseOf = (issued: IssuedTokens, idToken?: string): TokenResponse => ({
  access_token: issued.accessToken,
  token_type: 'Bearer',
  expires_in: issued.expiresIn,
  ...(issued.scope.length > 0 && { scope: issued.scope.join(' ') }),
  ...(issued.refreshToken !== undefined && { refresh_token: issued.refreshToken }),
  ...(idToken !== undefined && { id_token: idToken }),
});

/** Where apps exchange what they hold for tokens. */
@Public()
@Controller('token')
@UseFilters(OAuthErrorFilter)
export class TokenController {
  constructor(
    private readonly apps: AppsService,
    private readonly codes: CodeStore,
    private readonly flow: AuthorizationFlow,
    private readonly issuer: TokenIssuer,
    private readonly audit: AuditLog,
  ) {}

  @Post()
  @HttpCode(200)
  @CrossSite()
  @Throttle(TOKEN_LIMIT)
  @UseGuards(ThrottlerGuard)
  async token(@Req() req: Request): Promise<TokenResponse> {
    const params = formParams(req);
    const app = await this.apps.authenticate(parseClientAuth(req.headers.authorization, params));
    switch (params.get('grant_type')) {
      case 'authorization_code':
        return this.exchangeCode(app, params);
      case 'refresh_token':
        return this.refresh(app, params);
      case 'client_credentials':
        return this.issueForService(app, params);
      case null:
        throw new OAuthError('invalid_request', 'The grant_type is missing.');
      default:
        throw new OAuthError('unsupported_grant_type', 'This grant_type is not supported.');
    }
  }

  private async issueForService(app: AppRecord, params: URLSearchParams): Promise<TokenResponse> {
    if (app.type !== 'service') {
      throw new OAuthError('unauthorized_client', 'Only a service application can use this grant.');
    }
    checkResource(params, app);
    const scope = resolveScope(params.get('scope') ?? undefined, app);
    return responseOf(await this.issuer.issueForService(app, scope));
  }

  /** Nothing is consumed before every check has passed. */
  private async refresh(app: AppRecord, params: URLSearchParams): Promise<TokenResponse> {
    refuseService(app);
    const token = params.get('refresh_token');
    if (token === null) throw new OAuthError('invalid_request', 'The refresh_token is missing.');
    checkResource(params, app);
    return responseOf(await this.issuer.refresh(token, app, params.get('scope') ?? undefined));
  }

  private async exchangeCode(app: AppRecord, params: URLSearchParams): Promise<TokenResponse> {
    refuseService(app);
    const code = params.get('code');
    const verifier = params.get('code_verifier');
    if (code === null || verifier === null) {
      throw new OAuthError('invalid_request', 'The code or the code_verifier is missing.');
    }
    checkResource(params, app);
    const grant = await this.codes.find(code);
    const redirectUri = params.get('redirect_uri');
    // Before the code is used, and before a replay revokes anything: whoever saw a code, but cannot
    // redeem it, must not be able to use it up or to end a session with it.
    if (
      grant === undefined ||
      grant.clientId !== app.clientId ||
      (redirectUri !== null && redirectUri !== grant.redirectUri) ||
      !verifyPkce(verifier, grant.codeChallenge)
    ) {
      throw invalidGrant();
    }
    const issued = await this.redeem(code, grant, app.refreshEnabled);
    const idToken = grant.scope.includes('openid')
      ? await this.issuer.idToken(userGrantOf(grant), grant.nonce)
      : undefined;
    return responseOf(issued, idToken);
  }

  /** Uses the code, which is good for this request, and issues what it stands for. */
  private async redeem(
    code: string,
    grant: CodeGrant,
    withRefresh: boolean,
  ): Promise<IssuedTokens> {
    const outcome = await this.codes.consume(code);
    if (outcome === 'expired') throw invalidGrant();
    if (outcome !== 'ok') throw await this.replayed(grant, outcome.replayed);
    // Not one transaction with the code: the library's stores take connections of their own, and a
    // burst of requests that hold one while they wait for another would lock the pool up. So what
    // changed in the meantime is looked for at the end. If this fails halfway, the code stays used.
    const issued = await this.issuer.issueForUser(userGrantOf(grant), withRefresh);
    const link = await this.codes.linkTokens(code, issued);
    if (link === 'replayed') throw await this.replayed(grant, issued);
    const hasRefreshToken = issued.refreshToken !== undefined;
    if (link === 'gone' || !(await this.flow.stillHolds(grant, hasRefreshToken))) {
      await this.issuer.revoke(issued);
      throw invalidGrant();
    }
    return issued;
  }

  /** Somebody else has the code too, so nobody keeps its tokens (RFC 6749 4.1.2). */
  private async replayed(
    { userId, clientId }: CodeGrant,
    tokens: Partial<LinkedTokens>,
  ): Promise<OAuthError> {
    this.audit.warn({ action: 'code.replayed', reason: 'replayed', userId, clientId });
    await this.issuer.revoke(tokens);
    return invalidGrant();
  }
}
