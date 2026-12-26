import { randomUUID } from 'node:crypto';
import { type KeyStore, signJwt } from '@mik3dev/auth-crypto';
import {
  AuthenticationService,
  type AuthModuleOptions,
  type Session,
  type TokenRevocationStore,
} from '@mik3dev/nestjs-auth';
import { Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import type { AppRecord } from '../apps/apps.repository.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { DbKeyStore } from '../keys/db-key-store.js';
import { OAuthError } from '../oauth/errors.js';
import { refuseWiderScope } from '../oauth/scope.js';
import type { LinkedTokens } from './code-store.js';
import type { PgRefreshTokenStore } from './pg-refresh-token.store.js';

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
  refreshTokenStore: PgRefreshTokenStore;
  revocationStore: TokenRevocationStore;
}

/** Injection token of the one `IssuerOptions` that the library module and `TokenIssuer` share. */
export const ISSUER_OPTIONS = Symbol('ISSUER_OPTIONS');

export const issuerOptions = (
  { issuer, ttl }: Pick<ServerConfig, 'issuer' | 'ttl'>,
  keys: DbKeyStore,
  refreshTokenStore: PgRefreshTokenStore,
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

type AccessOnly = Pick<IssuedTokens, 'accessToken' | 'expiresIn'>;

const authTimeSec = ({ authTimeMs }: UserGrant): number => Math.floor(authTimeMs / 1000);

interface OwnClaims {
  jti: string;
  exp: number;
  /** The token of a service may have none. */
  scope?: string;
}

/** Reads a token that this server just signed: there is nothing to verify. */
function ownClaims(token: string): OwnClaims {
  const payload = Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8');
  return JSON.parse(payload) as OwnClaims;
}

/** One answer for every refresh token that is no good, so that it tells nothing about the token. */
const invalidGrant = (): OAuthError =>
  new OAuthError('invalid_grant', 'The refresh token is not valid for this request.');

/** Signs what the token endpoint gives out, and takes it back. */
@Injectable()
export class TokenIssuer {
  /** By audience. */
  private readonly services = new Map<string, AuthenticationService>();

  constructor(
    @Inject(ISSUER_OPTIONS) private readonly options: IssuerOptions,
    private readonly keys: DbKeyStore,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'ttl'>,
  ) {}

  /** An access token, with the first refresh token of a new family or without one. */
  async issueForUser(grant: UserGrant, withRefresh: boolean): Promise<IssuedTokens> {
    const issued = withRefresh ? await this.startFamily(grant) : await this.signAlone(grant);
    // GAP(G6): the library does not say which `jti` it gave to the token.
    const { jti, exp } = ownClaims(issued.accessToken);
    return { ...issued, scope: grant.scope, jti, accessExpiresAt: exp * 1000 };
  }

  /** An access token for the app itself: nobody signed in. */
  // GAP(G7): without `issueSession`, which wants an `amr` and stores a refresh token.
  async issueForService(
    { clientId, audience }: Pick<AppRecord, 'clientId' | 'audience'>,
    scope: string[],
  ): Promise<IssuedTokens> {
    const claims = {
      sub: clientId,
      client_id: clientId,
      // An empty string is not a scope (RFC 6749 3.3).
      ...(scope.length > 0 && { scope: scope.join(' ') }),
    };
    const issued = await this.signAccess(claims, audience);
    const { jti, exp } = ownClaims(issued.accessToken);
    return { ...issued, scope, jti, accessExpiresAt: exp * 1000 };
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
    // GAP(G3): the library consumes a token without knowing who presents it, so whatever can refuse
    // the request comes before.
    const stored = await this.options.refreshTokenStore.peek(token);
    if (stored?.clientId !== app.clientId || !app.refreshEnabled) throw invalidGrant();
    // This comes before the library looks at expiry and revocation: an app that asks for a wider
    // scope with an expired or revoked token of its own, not used yet, gets `invalid_scope`.
    // Harmless: no other app gets this far.
    // A token that was used has no scope any more. The library has to see it: it is a replay.
    if (stored.scope !== undefined) refuseWiderScope(requestedScope, stored.scope);
    const { accessToken, refreshToken, expiresIn } = await this.rotate(token, app.audience);
    const { jti, exp, scope } = ownClaims(accessToken);
    return {
      accessToken,
      refreshToken,
      expiresIn,
      scope: scope?.split(' ') ?? [],
      familyId: stored.familyId,
      jti,
      accessExpiresAt: exp * 1000,
    };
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
    await this.serviceFor(null).revokeAccessToken({ jti, exp: accessExpiresAt / 1000 });
  }

  private async rotate(token: string, audience: string | null): Promise<Session> {
    try {
      return await this.serviceFor(audience).refreshSession(token);
    } catch (error) {
      // Nothing else: told that its token is no good, an app throws it away.
      if (error instanceof UnauthorizedException) throw invalidGrant();
      throw error;
    }
  }

  private async startFamily(
    grant: UserGrant,
  ): Promise<Pick<IssuedTokens, 'accessToken' | 'refreshToken' | 'expiresIn' | 'familyId'>> {
    const session = await this.serviceFor(grant.audience).issueSession(grant.subject, {
      amr: grant.amr,
      authTimeSec: authTimeSec(grant),
      scope: grant.scope,
      // GAP(G4): the library knows no clients. The store copies both into its columns.
      claims: { client_id: grant.clientId, sid: grant.sid },
    });
    const { accessToken, refreshToken, expiresIn } = session;
    // GAP(G6): nor does it say which family it started.
    const stored = await this.options.refreshTokenStore.peek(refreshToken);
    if (stored === undefined) throw new Error('the refresh token was not stored');
    return { accessToken, refreshToken, expiresIn, familyId: stored.familyId };
  }

  // GAP(G7): `issueSession` always stores a refresh token. This is its access token without one.
  private signAlone(grant: UserGrant): Promise<AccessOnly> {
    const claims = {
      sub: grant.subject,
      client_id: grant.clientId,
      sid: grant.sid,
      amr: grant.amr,
      auth_time: authTimeSec(grant),
      scope: grant.scope.join(' '),
    };
    return this.signAccess(claims, grant.audience);
  }

  private async signAccess(
    claims: Record<string, unknown>,
    audience: string | null,
  ): Promise<AccessOnly> {
    const expiresIn = this.config.ttl.accessSec;
    const accessToken = await signJwt(await this.keys.access.getActiveSigningKey(), claims, {
      issuer: this.options.issuer,
      audience: audience ?? this.options.issuer,
      expiresIn,
      typ: 'at+jwt',
      jwtId: randomUUID(),
    });
    return { accessToken, expiresIn };
  }

  // GAP(G2): an `AuthenticationService` has one audience, so there is one for each.
  private serviceFor(appAudience: string | null): AuthenticationService {
    const audience = appAudience ?? this.options.issuer;
    const known = this.services.get(audience);
    if (known !== undefined) return known;
    const { keyStore, refreshTokenStore, revocationStore } = this.options;
    const service = new AuthenticationService(
      keyStore,
      { ...this.options, audience },
      refreshTokenStore,
      () => Date.now(),
      revocationStore,
    );
    this.services.set(audience, service);
    return service;
  }
}
