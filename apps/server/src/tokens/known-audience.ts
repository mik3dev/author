import {
  type KeyStore,
  localKeyResolver,
  type SigningAlgorithm,
  TokenError,
  verifyJwt,
} from '@mik3dev/auth-crypto';
import type { JwtPayload } from '@mik3dev/nestjs-auth';
import { Inject, Injectable } from '@nestjs/common';
import { AppsRepository } from '../apps/apps.repository.js';
import { unverifiedClaims } from '../oauth/unverified-claims.js';
import { ISSUER_OPTIONS, type IssuerOptions } from './token-issuer.js';

/** The two kinds of token that this server signs, and the key line of each. */
const ALGORITHMS = {
  'at+jwt': 'Ed25519',
  JWT: 'RS256',
} as const satisfies Record<string, SigningAlgorithm>;

interface KnownAudienceOptions {
  issuer: string;
  typ: keyof typeof ALGORITHMS;
  isKnown: (aud: string) => Promise<boolean>;
}

/** What a token says its audience is, before anybody has verified it. */
export function claimedAudience(token: string): string | undefined {
  const { aud } = unverifiedClaims(token);
  // We never sign a list, nor an empty one, which `verifyJwt` takes for a mistake of ours.
  return typeof aud === 'string' && aud !== '' ? aud : undefined;
}

/**
 * The claims of a token of ours for any of the audiences that `isKnown` accepts; undefined when it
 * is anything else. Throws only when it cannot tell, because the keys or the look-up fail.
 */
// `verifyJwt` wants to know every audience to accept, and here a look-up decides. So the
// token's own `aud` is read before anything is verified, only to choose which one to require.
export async function verifyForKnownAudience(
  token: string,
  store: KeyStore,
  { issuer, typ, isKnown }: KnownAudienceOptions,
): Promise<Partial<JwtPayload> | undefined> {
  const audience = claimedAudience(token);
  if (audience === undefined || !(await isKnown(audience))) return undefined;
  // No `keyStoreResolver`: the error of `verifyJwt` would not say why a store failed.
  const resolver = localKeyResolver(await store.getVerificationKeys());
  try {
    return await verifyJwt(token, resolver, {
      issuer,
      audience,
      algorithms: [ALGORITHMS[typ]],
      typ: { values: [typ] },
    });
  } catch (error) {
    if (error instanceof TokenError) return undefined;
    throw error;
  }
}

/** What this server needs to know of an access token. */
export interface AccessTokenClaims {
  subject: string;
  clientId: string;
  audience: string;
  scope: readonly string[];
  jti: string;
  expiresAtMs: number;
}

/** Reads the access tokens that come back to this server. */
@Injectable()
export class AccessTokens {
  constructor(
    @Inject(ISSUER_OPTIONS) private readonly options: IssuerOptions,
    private readonly apps: AppsRepository,
  ) {}

  /**
   * Undefined for anything but a live access token of an app that is enabled, for the audience that
   * the app has now. The database is asked nothing about a token that we did not sign.
   */
  async verify(token: string): Promise<AccessTokenClaims | undefined> {
    const { issuer, revocationStore } = this.options;
    const claims = await this.read(token);
    if (claims === undefined) return undefined;
    if (await revocationStore.isRevoked(claims.jti, Date.now())) return undefined;
    const app = await this.apps.findByClientId(claims.clientId);
    if (app === undefined || app.disabled) return undefined;
    return claims.audience === (app.audience ?? issuer) ? claims : undefined;
  }

  /**
   * Any access token of ours that has not expired, also one that `verify` refuses today: the app may
   * get back the audience of the token while it lives.
   */
  async verifyForRevocation(token: string): Promise<AccessTokenClaims | undefined> {
    return this.read(token);
  }

  private async read(token: string): Promise<AccessTokenClaims | undefined> {
    const { issuer, keyStore } = this.options;
    const claims = await verifyForKnownAudience(token, keyStore, {
      issuer,
      typ: 'at+jwt',
      isKnown: async () => true, // which one it must be depends on the app, and so on the claims
    });
    const { sub, aud, jti, exp, scope, client_id: clientId } = claims ?? {};
    // The token endpoint gives all of these.
    if (sub === undefined || jti === undefined || exp === undefined) return undefined;
    if (typeof clientId !== 'string' || typeof aud !== 'string') return undefined;
    return {
      subject: sub,
      clientId,
      audience: aud,
      scope: scope?.split(' ') ?? [],
      jti,
      expiresAtMs: exp * 1000,
    };
  }
}
