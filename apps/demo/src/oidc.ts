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

/**
 * A login that worked. The tokens are for "Call API", "Refresh token" and "Log out", and are never
 * in a page, a log or a cookie: a page shows what `decode` reads. The access token and the refresh
 * token go only from the memory of the demo to author and the API. The ID token also passes through
 * the browser, in the address of `endSessionUrl`.
 */
export interface LoginResult {
  /** The client that signed in, for the requests that follow. */
  provider: client.Configuration;
  /** What to call the user. */
  name: string;
  scope: string;
  idToken: string;
  accessToken: string;
  /** Undefined when the app has refresh tokens switched off in author. */
  refreshToken: string | undefined;
  /** When the tokens last changed, if they did. */
  refreshedAt?: number;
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
export function decode(token: string): DecodedToken | undefined {
  const parts = token.split('.');
  if (parts.length !== 3) return undefined;
  try {
    const [header, claims] = parts
      .slice(0, 2)
      .map(part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')) as unknown);
    return { header, claims };
  } catch {
    return undefined; // an opaque token that happens to have two dots
  }
}

/** Takes what author sent to the callback and exchanges the code. `withName` is the last step. */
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
    provider: pending.provider,
    name: sub,
    scope: tokens.scope ?? SCOPE, // left out when it is what was asked for
    idToken: tokens.id_token as string,
    accessToken: tokens.access_token,
    refreshToken: tokens.refresh_token,
  };
}

/**
 * Asks `/userinfo` what to call the user: their name, else their email, else still their subject.
 * Not a part of `finishLogin`, because when this fails somebody has to give the tokens back.
 */
export async function withName(login: LoginResult): Promise<LoginResult> {
  const { provider, accessToken, name: subject } = login;
  try {
    const { name, email } = await client.fetchUserInfo(provider, accessToken, subject);
    // openid-client checks only `sub`: the rest is whatever was sent.
    const texts = [name, email].filter(value => typeof value === 'string');
    return { ...login, name: texts.find(text => text.trim() !== '') ?? subject };
  } catch (error) {
    throw new UserInfoError('No answer from /userinfo to use', { cause: error });
  }
}

/** New tokens for the refresh token, which works once: never call this twice with the same one. */
export async function refreshLogin(
  login: LoginResult & { refreshToken: string },
): Promise<LoginResult> {
  const tokens = await client.refreshTokenGrant(login.provider, login.refreshToken);
  return {
    ...login,
    scope: tokens.scope ?? login.scope,
    accessToken: tokens.access_token,
    refreshToken: tokens.refresh_token ?? login.refreshToken, // a server may let it go on
    refreshedAt: Date.now(),
  };
}

/** Gives the tokens back. With the refresh token, author ends every one that came from it. */
export async function revokeLogin(login: LoginResult): Promise<void> {
  const { provider, refreshToken, accessToken } = login;
  await client.tokenRevocation(provider, refreshToken ?? accessToken);
}

/** Comes back from author in `state`, and tells the start page what to say. */
export const LOGGED_OUT = 'logged-out';

/** Where to send the browser to end the session that it has in author. */
export function endSessionUrl(config: DemoConfig, { provider, idToken }: LoginResult): URL {
  // Adds the `client_id`: once the ID token has expired, that is all that names the app.
  return client.buildEndSessionUrl(provider, {
    id_token_hint: idToken,
    post_logout_redirect_uri: `${config.publicUrl}/`,
    state: LOGGED_OUT, // nothing to protect here, unlike the `state` of a login: a word will do
  });
}
