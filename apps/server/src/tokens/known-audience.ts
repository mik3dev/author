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

/** What a token says its audience is. Nobody has verified it: anybody can write it. */
export function claimedAudience(token: string): string | undefined {
  try {
    const payload = Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8');
    const aud = (JSON.parse(payload) as { aud?: unknown } | null)?.aud;
    return typeof aud === 'string' ? aud : undefined; // we never sign a list
  } catch (error) {
    if (error instanceof SyntaxError) return undefined;
    throw error;
  }
}

/**
 * The claims of a token of ours for any of the audiences that `isKnown` accepts; undefined when it
 * is anything else. Throws only when it cannot tell, because the keys or the look-up fail.
 */
// GAP(G8): `verifyJwt` wants the one audience to expect. So the token's own `aud` is read before
// anything is verified, only to choose which one to require.
export async function verifyForKnownAudience(
  token: string,
  store: KeyStore,
  { issuer, typ, isKnown }: KnownAudienceOptions,
): Promise<JwtPayload | undefined> {
  const audience = claimedAudience(token);
  // GAP(G18): with `undefined` as the audience to expect, `verifyJwt` accepts any token of ours.
  if (audience === undefined || !(await isKnown(audience))) return undefined;
  // GAP(G19): no `keyStoreResolver`: `verifyJwt` would report a store that fails as a bad token.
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

  /** Undefined for anything but a live access token of an app that is enabled. */
  async verify(token: string): Promise<AccessTokenClaims | undefined> {
    const { issuer, revocationStore } = this.options;
    const claims = await this.read(
      token,
      async aud => aud === issuer || this.apps.isKnownAudience(aud),
    );
    if (claims === undefined) return undefined;
    if (await revocationStore.isRevoked(claims.jti, Date.now())) return undefined;
    const app = await this.apps.findByClientId(claims.clientId);
    return app === undefined || app.disabled ? undefined : claims;
  }

  /**
   * Any access token of ours that has not expired, also one that `verify` refuses today: its
   * audience, no longer registered, may be registered again while the token lives.
   */
  async verifyForRevocation(token: string): Promise<AccessTokenClaims | undefined> {
    return this.read(token, async () => true);
  }

  private async read(
    token: string,
    isKnown: (aud: string) => Promise<boolean>,
  ): Promise<AccessTokenClaims | undefined> {
    const { issuer, keyStore } = this.options;
    const claims = await verifyForKnownAudience(token, keyStore, {
      issuer,
      typ: 'at+jwt',
      isKnown,
    });
    const { sub, jti, exp, scope, client_id: clientId } = claims ?? {};
    // The token endpoint gives all of these. The library's own `issueSession` leaves out the client.
    if (sub === undefined || jti === undefined || exp === undefined) return undefined;
    if (typeof clientId !== 'string') return undefined;
    return {
      subject: sub,
      clientId,
      scope: scope?.split(' ') ?? [],
      jti,
      expiresAtMs: exp * 1000,
    };
  }
}
