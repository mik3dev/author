import type { OAuthClient } from './client.js';
import { OAuthError, type OAuthErrorCode } from './errors.js';
import { isS256Challenge } from './pkce.js';
import { matchesRedirectUri } from './redirect-uri.js';
import { allowedScopes, resolveScope } from './scope.js';

export interface AuthorizationRequest {
  clientId: string;
  redirectUri: string;
  state?: string;
  nonce?: string;
  codeChallenge: string;
  scope: string[];
  audience: string | null;
  prompt?: 'none' | 'login';
  maxAgeSec?: number;
  loginHint?: string;
}

export type AuthorizeOutcome =
  | { kind: 'ok'; request: AuthorizationRequest }
  | { kind: 'page'; error: OAuthError } // never redirect
  | { kind: 'redirect'; redirectUri: string; state?: string; error: OAuthError };

const MAX_AGE = /^\d{1,10}$/;
// Every request is stored, and anyone can make one.
const MAX_VALUE_LENGTH = 4096;

export function validateAuthorizeRequest(
  params: URLSearchParams,
  client: OAuthClient | undefined,
): AuthorizeOutcome {
  const clientIds = values(params, 'client_id');
  if (!client || clientIds.length === 0) {
    return page('invalid_client', 'The application is missing or unknown.');
  }
  const redirectUris = values(params, 'redirect_uri');
  if (clientIds.length > 1 || redirectUris.length > 1) {
    return page('invalid_request', 'The client_id or redirect_uri parameter is repeated.');
  }
  const [redirectUri] = redirectUris;
  if (!redirectUri || !matchesRedirectUri(redirectUri, client)) {
    return page('invalid_request', 'The redirect_uri is missing or not registered.');
  }
  if (client.type === 'service') {
    return page('invalid_request', 'This application cannot sign users in.');
  }
  // From here on the redirect URI is trusted, so errors go back to the application.
  try {
    return { kind: 'ok', request: readRequest(params, client, redirectUri) };
  } catch (error) {
    if (!(error instanceof OAuthError)) throw error;
    return { kind: 'redirect', redirectUri, ...returnableState(params), error };
  }
}

/** Whether a stored request, or its code, would still be accepted, with the app as it is now. */
export function isStillValid(
  request: Pick<AuthorizationRequest, 'redirectUri' | 'audience' | 'scope'>,
  client: OAuthClient,
): boolean {
  const allowed = allowedScopes(client);
  return (
    matchesRedirectUri(request.redirectUri, client) &&
    request.audience === client.audience &&
    request.scope.every(scope => allowed.has(scope))
  );
}

/** Appended as text: parsing and re-serializing would change what the app registered. */
export function authorizationResponseUrl(
  redirectUri: string,
  issuer: string,
  params: Record<string, string | undefined>,
): string {
  const defined = Object.entries({ ...params, iss: issuer }).filter(
    (entry): entry is [string, string] => entry[1] !== undefined,
  );
  const separator = !redirectUri.includes('?') ? '?' : /[?&]$/.test(redirectUri) ? '' : '&';
  return `${redirectUri}${separator}${new URLSearchParams(defined).toString()}`;
}

/**
 * A login made after the request was created was made for it, so it satisfies `prompt=login` and any
 * `max_age`, however long ago it is by now: asking again would never end with a small one.
 */
export function nextStep(
  request: AuthorizationRequest,
  createdAtMs: number,
  session: { authTimeMs: number } | undefined,
  nowMs: number,
): 'issue' | 'login' | 'login_required' {
  const { prompt, maxAgeSec = Infinity } = request;
  const usable =
    session !== undefined &&
    (session.authTimeMs >= createdAtMs ||
      (prompt !== 'login' && nowMs - session.authTimeMs <= maxAgeSec * 1000));
  if (usable) return 'issue';
  return request.prompt === 'none' ? 'login_required' : 'login';
}

/** An empty value counts as omitted (RFC 6749 3.1). */
function values(params: URLSearchParams, name: string): string[] {
  return params.getAll(name).filter(value => value !== '');
}

function single(params: URLSearchParams, name: string): string | undefined {
  return values(params, name)[0];
}

function page(code: OAuthErrorCode, description: string): AuthorizeOutcome {
  return { kind: 'page', error: new OAuthError(code, description) };
}

/** A repeated or unstorable state is not echoed. */
function returnableState(params: URLSearchParams): { state?: string } {
  const [state, ...others] = values(params, 'state');
  return state === undefined || others.length > 0 || !isStorable(state) ? {} : { state };
}

/** The request is stored as jsonb, which rejects NUL. */
function isStorable(value: string): boolean {
  return value.length <= MAX_VALUE_LENGTH && !value.includes('\0');
}

/** Throws the `OAuthError` to send back to the redirect URI. */
function readRequest(
  params: URLSearchParams,
  client: OAuthClient,
  redirectUri: string,
): AuthorizationRequest {
  checkParameters(params);
  const codeChallenge = readCodeChallenge(params);
  const scope = resolveScope(single(params, 'scope'), client);
  // RFC 8707 lets `resource` repeat; an app has a single audience.
  if (values(params, 'resource').some(resource => resource !== client.audience)) {
    throw new OAuthError('invalid_target', 'The resource is not the audience of this application.');
  }
  return {
    clientId: client.clientId,
    redirectUri,
    ...optional('state', storable(params, 'state')),
    ...optional('nonce', storable(params, 'nonce')),
    codeChallenge,
    scope,
    audience: client.audience,
    ...readFreshness(params),
    ...optional('loginHint', storable(params, 'login_hint')),
  };
}

/** One pass: `getAll` per name is quadratic, and anyone can send thousands of names. */
function checkRepeated(params: URLSearchParams): void {
  const seen = new Set<string>();
  for (const [name, value] of params) {
    // Empty counts as omitted; `resource` may repeat (RFC 8707).
    if (value === '' || name === 'resource') continue;
    if (seen.has(name)) throw new OAuthError('invalid_request', 'A parameter is repeated.');
    seen.add(name);
  }
}

function checkParameters(params: URLSearchParams): void {
  checkRepeated(params);
  // Checked first: with a request object the other parameters may all be inside it.
  if (single(params, 'request')) {
    throw new OAuthError('request_not_supported', 'The request parameter is not supported.');
  }
  if (single(params, 'request_uri')) {
    throw new OAuthError(
      'request_uri_not_supported',
      'The request_uri parameter is not supported.',
    );
  }
  const responseType = single(params, 'response_type');
  if (!responseType) throw new OAuthError('invalid_request', 'The response_type is missing.');
  if (responseType !== 'code') {
    throw new OAuthError('unsupported_response_type', 'Only response_type=code is supported.');
  }
  if ((single(params, 'response_mode') ?? 'query') !== 'query') {
    throw new OAuthError('invalid_request', 'Only response_mode=query is supported.');
  }
}

function readCodeChallenge(params: URLSearchParams): string {
  const challenge = single(params, 'code_challenge');
  if (!challenge || !isS256Challenge(challenge)) {
    throw new OAuthError('invalid_request', 'A PKCE code_challenge is required.');
  }
  if (single(params, 'code_challenge_method') !== 'S256') {
    throw new OAuthError('invalid_request', 'The code_challenge_method must be S256.');
  }
  return challenge;
}

function storable(params: URLSearchParams, name: string): string | undefined {
  const value = single(params, name);
  if (value !== undefined && !isStorable(value)) {
    throw new OAuthError('invalid_request', 'A parameter is too long or contains a NUL character.');
  }
  return value;
}

/** How recent the user's login must be, from `prompt` and `max_age`. */
function readFreshness(
  params: URLSearchParams,
): Pick<AuthorizationRequest, 'prompt' | 'maxAgeSec'> {
  const prompts = new Set(single(params, 'prompt')?.split(' ').filter(Boolean));
  if (prompts.has('none') && prompts.size > 1) {
    throw new OAuthError('invalid_request', 'prompt=none cannot be combined with other values.');
  }
  const maxAge = single(params, 'max_age');
  if (maxAge !== undefined && !MAX_AGE.test(maxAge)) {
    throw new OAuthError('invalid_request', 'The max_age must be a number of seconds.');
  }
  const maxAgeSec = maxAge === undefined ? undefined : Number(maxAge);
  if (prompts.has('none')) return { prompt: 'none', ...optional('maxAgeSec', maxAgeSec) };
  // OIDC Core 3.1.2.1: max_age=0 means the same as prompt=login.
  if (maxAgeSec === 0) return { prompt: 'login' };
  const login = prompts.has('login') || prompts.has('select_account');
  return { ...(login && { prompt: 'login' }), ...optional('maxAgeSec', maxAgeSec) };
}

/** Leaves the property out instead of setting it to `undefined`. */
function optional<K extends string, V>(name: K, value: V | undefined): Partial<Record<K, V>> {
  return value === undefined ? {} : ({ [name]: value } as Record<K, V>);
}
