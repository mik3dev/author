import { type KeyStore, signJwt } from '@mik3dev/auth-crypto';
import {
  AuthenticationService,
  type AuthModuleOptions,
  type IssuedAccessToken,
  type RefreshTokenStore,
  type Session,
  type TokenRevocationStore,
} from '@mik3dev/nestjs-auth';
import { Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import type { AppRecord } from '../apps/apps.repository.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { DbKeyStore } from '../keys/db-key-store.js';
import { OAuthError } from '../oauth/errors.js';
import { refuseWiderScope } from '../oauth/scope.js';
import { sha256Hex } from '../opaque.js';
import type { LinkedTokens } from './code-store.js';

/** Who signed in, how, and what they granted to which app. */
export interface UserGrant {
  subject: string;
  clientId: string;
  sid: string;
  /** The audience of the app; null for this server's own. */
  audience: string | null;
  scope: string[];
  amr: string[];
  authTimeMs: number;
}

export interface IssuedTokens {
  accessToken: string;
  refreshToken?: string;
  /** Of the access token, in seconds. */
  expiresIn: number;
  scope: string[];
  familyId?: string;
  jti: string;
  accessExpiresAt: number;
}

/** The library's options, with the parts that this server always gives it. */
export interface IssuerOptions extends AuthModuleOptions {
  keyStore: KeyStore;
  refreshTokenStore: RefreshTokenStore;
  revocationStore: TokenRevocationStore;
}

/** Injection token of the one `IssuerOptions` that the library module and this server share. */
export const ISSUER_OPTIONS = Symbol('ISSUER_OPTIONS');

export const issuerOptions = (
  { issuer, ttl }: Pick<ServerConfig, 'issuer' | 'ttl'>,
  keys: DbKeyStore,
  refreshTokenStore: RefreshTokenStore,
  revocationStore: TokenRevocationStore,
): IssuerOptions => ({
  keyStore: keys.access,
  issuer,
  audience: issuer,
  accessTokenExpiresIn: ttl.accessSec,
  refreshTokenExpiresIn: ttl.refreshSec,
  sessionMaxAge: ttl.refreshMaxSec,
  refreshTokenStore,
  revocationStore,
  globalGuard: false,
});

const authTimeSec = ({ authTimeMs }: UserGrant): number => Math.floor(authTimeMs / 1000);

/** What the library issued, as the token endpoint and the code store need it. */
const issuedOf = (issued: IssuedAccessToken): IssuedTokens => ({
  accessToken: issued.accessToken,
  expiresIn: issued.expiresIn,
  scope: issued.scope?.split(' ') ?? [],
  jti: issued.jti,
  accessExpiresAt: issued.exp * 1000,
});

const issuedWithRefresh = (session: Session): IssuedTokens => ({
  ...issuedOf(session),
  refreshToken: session.refreshToken,
  familyId: session.sessionId,
});

/** One answer for every refresh token that is no good, so that it tells nothing about the token. */
const invalidGrant = (): OAuthError =>
  new OAuthError('invalid_grant', 'The refresh token is not valid for this request.');

/** Signs what the token endpoint gives out, and takes it back. */
@Injectable()
export class TokenIssuer {
  constructor(
    @Inject(ISSUER_OPTIONS)
    private readonly options: Pick<IssuerOptions, 'issuer' | 'refreshTokenStore'>,
    private readonly auth: AuthenticationService,
    private readonly keys: DbKeyStore,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'ttl'>,
  ) {}

  /** An access token, with the first refresh token of a new family or without one. */
  async issueForUser(grant: UserGrant, withRefresh: boolean): Promise<IssuedTokens> {
    const options = {
      amr: grant.amr,
      authTimeSec: authTimeSec(grant),
      scope: grant.scope,
      clientId: grant.clientId,
      audience: grant.audience ?? undefined,
      loginId: grant.sid,
    };
    return withRefresh
      ? issuedWithRefresh(await this.auth.issueSession(grant.subject, options))
      : issuedOf(await this.auth.issueAccessToken(grant.subject, options));
  }

  /** An access token for the app itself: nobody signed in. */
  async issueForService(
    { clientId, audience }: Pick<AppRecord, 'clientId' | 'audience'>,
    scope: string[],
  ): Promise<IssuedTokens> {
    return issuedOf(
      await this.auth.issueAccessToken(clientId, {
        clientId,
        audience: audience ?? undefined,
        // An empty string is not a scope (RFC 6749 3.3).
        ...(scope.length > 0 && { scope }),
      }),
    );
  }

  /**
   * Exchanges a refresh token of the app for new tokens with the same scope. Throws the `OAuthError`
   * to answer with; any other error is a failure of ours, and the app should keep its token.
   */
  async refresh(
    token: string,
    app: AppRecord,
    requestedScope: string | undefined,
  ): Promise<IssuedTokens> {
    if (!app.refreshEnabled) throw invalidGrant();
    // The library knows neither the app's audience nor which scope is asked for, so both are checked
    // before it uses the token up. Only for the app of the token: any other learns nothing about it.
    const found = await this.options.refreshTokenStore.find(sha256Hex(token), Date.now());
    if (found.status === 'ok' && found.record.session.clientId === app.clientId) {
      const { audience, scope } = found.record.session;
      if (audience !== (app.audience ?? undefined)) throw invalidGrant();
      refuseWiderScope(requestedScope, scope?.split(' ') ?? []);
    }
    try {
      return issuedWithRefresh(await this.auth.refreshSession(token, { clientId: app.clientId }));
    } catch (error) {
      // Nothing else: told that its token is no good, an app throws it away.
      if (error instanceof UnauthorizedException) throw invalidGrant();
      throw error;
    }
  }

  /** Who signed in, for the app itself. Without profile data: that is what /userinfo is for. */
  // GAP(G5): signed with a key store of its own.
  async idToken(grant: UserGrant, nonce: string | undefined): Promise<string> {
    const claims = {
      sub: grant.subject,
      sid: grant.sid,
      amr: grant.amr,
      auth_time: authTimeSec(grant),
      ...(nonce !== undefined && { nonce }),
    };
    return signJwt(await this.keys.id.getActiveSigningKey(), claims, {
      issuer: this.options.issuer,
      audience: grant.clientId,
      expiresIn: this.config.ttl.idSec,
      typ: 'JWT',
    });
  }

  /** Takes back what a code produced, as far as it is known. */
  async revoke({ familyId, jti, accessExpiresAt }: Partial<LinkedTokens>): Promise<void> {
    if (familyId !== undefined) await this.options.refreshTokenStore.revokeFamily(familyId);
    if (jti === undefined || accessExpiresAt === undefined) return;
    await this.auth.revokeAccessToken({ jti, exp: accessExpiresAt / 1000 });
  }
}
