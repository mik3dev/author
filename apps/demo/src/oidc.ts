// The client side of the demo, on openid-client: an implementation of the protocol that we did not
// write, which checks `state`, `nonce`, PKCE, `iss` and the ID token.
import * as client from 'openid-client';
import type { DemoConfig } from './config.js';
import { UserInfoError } from './failures.js';

export const SCOPE = 'openid profile email';
const TIMEOUT_SEC = 10;

export interface Credentials {
  clientId: string;
  /** Empty for a public app. */
  clientSecret: string;
}

/** One login attempt: its values are used once. */
export interface PendingLogin {
  provider: client.Configuration;
  state: string;
  nonce: string;
  codeVerifier: string;
}

export interface DecodedToken {
  header: unknown;
  claims: unknown;
}

/** What a page shows of a login. No token is kept: only what was read from them. */
export interface LoginResult {
  /** What to call the user. */
  name: string;
  scope: string;
  idToken: DecodedToken | undefined;
  accessToken: DecodedToken | undefined;
}

/**
 * From inside a container, the issuer's public address is not author: requests for that origin go to
 * the internal one instead, and every other request is left alone.
 */
export function internalFetch(config: DemoConfig): typeof fetch {
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.origin !== config.issuer) return fetch(input, init);
    const target = `${config.internalIssuerUrl}${url.pathname}${url.search}`;
    const request = input instanceof Request ? new Request(target, input) : target;
    return fetch(request, { ...init, redirect: 'manual' });
  };
}

function discover(
  config: DemoConfig,
  { clientId, clientSecret }: Credentials,
): Promise<client.Configuration> {
  const send = internalFetch(config);
  // In the body rather than in a Basic header: author answers a wrong header with a challenge, which
  // openid-client reports without the error code that the page explains.
  const auth = clientSecret === '' ? client.None() : client.ClientSecretPost(clientSecret);
  return client.discovery(new URL(config.issuer), clientId, undefined, auth, {
    [client.customFetch]: (url, options) => send(url, options as RequestInit),
    execute: [
      client.enableNonRepudiationChecks, // also verifies the signature of the ID token
      ...(config.insecureHttp ? [client.allowInsecureRequests] : []),
    ],
    timeout: TIMEOUT_SEC,
  });
}

/** Where to send the browser, and what to remember until it comes back. */
export async function startLogin(
  config: DemoConfig,
  credentials: Credentials,
): Promise<{ url: URL; pending: PendingLogin }> {
  const pending: PendingLogin = {
    provider: await discover(config, credentials),
    state: client.randomState(),
    nonce: client.randomNonce(),
    codeVerifier: client.randomPKCECodeVerifier(),
  };
  const url = client.buildAuthorizationUrl(pending.provider, {
    redirect_uri: `${config.publicUrl}/callback`,
    scope: SCOPE,
    code_challenge: await client.calculatePKCECodeChallenge(pending.codeVerifier),
    code_challenge_method: 'S256',
    state: pending.state,
    nonce: pending.nonce,
  });
  return { url, pending };
}

/** Reads a token without checking it, for display only. Undefined when it is not a JWT. */
function decode(token: string | undefined): DecodedToken | undefined {
  const parts = token?.split('.');
  if (parts?.length !== 3) return undefined;
  try {
    const [header, claims] = parts
      .slice(0, 2)
      .map(part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')) as unknown);
    return { header, claims };
  } catch {
    return undefined; // an opaque token that happens to have two dots
  }
}

/** What to call the user, from `/userinfo`: their name, else their email, else their subject. */
async function nameOf(
  provider: client.Configuration,
  accessToken: string,
  subject: string,
): Promise<string> {
  try {
    const { name, email } = await client.fetchUserInfo(provider, accessToken, subject);
    // openid-client checks only `sub`: the rest is whatever was sent.
    const texts = [name, email].filter(value => typeof value === 'string');
    return texts.find(text => text.trim() !== '') ?? subject;
  } catch (error) {
    throw new UserInfoError('No answer from /userinfo to use', { cause: error });
  }
}

/** Takes what author sent to the callback, exchanges the code, and asks who signed in. */
export async function finishLogin(pending: PendingLogin, callback: URL): Promise<LoginResult> {
  const tokens = await client.authorizationCodeGrant(pending.provider, callback, {
    pkceCodeVerifier: pending.codeVerifier,
    expectedState: pending.state,
    expectedNonce: pending.nonce,
    idTokenExpected: true,
  });
  // `idTokenExpected` makes sure there are claims.
  const { sub } = tokens.claims() as client.IDToken;
  return {
    name: await nameOf(pending.provider, tokens.access_token, sub),
    scope: tokens.scope ?? SCOPE, // left out when it is what was asked for
    idToken: decode(tokens.id_token),
    accessToken: decode(tokens.access_token),
  };
}
