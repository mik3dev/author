import type { OAuthClient } from './client.js';
import { OAuthError, type OAuthErrorCode } from './errors.js';
import { checkResource, sentOnce } from './params.js';
import { isS256Challenge } from './pkce.js';
import { matchesRedirectUri, withParams } from './redirect-uri.js';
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
  /** Whom the app expects, from its `id_token_hint`. Nobody has verified it. */
  hintedSubject?: string;
}

/** A request that waits for its user. */
export interface StoredRequest {
  request: AuthorizationRequest;
  createdAtMs: number;
  app: Pick<OAuthClient, 'type'>;
  /** The session that its user opened for this request, or said yes to the app with. */
  confirmedSid: string | null;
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

export const authorizationResponseUrl = (
  redirectUri: string,
  issuer: string,
  params: Record<string, string | undefined>,
): string => withParams(redirectUri, { ...params, iss: issuer });

/**
 * A login newer than the request satisfies `prompt=login` and any `max_age`, however long ago it is
 * by now: asking again would never end with a small one. It says no more than that: a program can
 * make a request by itself, and open it once somebody has signed in to another app. What the user
 * did for this request is only what `confirmedSid` says.
 *
 * The session of somebody other than the hinted user is no session. When they signed in for this
 * request, that is the answer to the app (OIDC Core 3.1.2.1), and not a reason to ask again.
 */
export function nextStep(
  { request, createdAtMs, app, confirmedSid }: StoredRequest,
  session: { sid: string; userId: string; authTimeMs: number } | undefined,
  nowMs: number,
): 'issue' | 'login' | 'login_required' | 'confirm' | 'interaction_required' {
  const { prompt, maxAgeSec = Infinity, hintedSubject, redirectUri } = request;
  const silent = prompt === 'none';
  if (session === undefined) return silent ? 'login_required' : 'login';
  const { sid, userId, authTimeMs } = session;
  const confirmed = sid === confirmedSid;
  if (hintedSubject !== undefined && userId !== hintedSubject) {
    return silent || confirmed ? 'login_required' : 'login';
  }
  const recent =
    authTimeMs >= createdAtMs || (prompt !== 'login' && nowMs - authTimeMs <= maxAgeSec * 1000);
  if (!recent) return silent ? 'login_required' : 'login';
  if (confirmed || !canBeAnyProgram(app, redirectUri)) return 'issue';
  return silent ? 'interaction_required' : 'confirm';
}

/**
 * Whether any program on the user's computer can send this request and get its answer: there is no
 * secret, and nobody owns a private scheme or a loopback port. So the user has to take part, also
 * when they are signed in (RFC 8252 8.6, draft-18 7.3.1).
 */
const canBeAnyProgram = ({ type }: Pick<OAuthClient, 'type'>, redirectUri: string): boolean =>
  type === 'public' && new URL(redirectUri).protocol !== 'https:';

/** An empty value counts as omitted (RFC 6749 3.1). */
function values(params: URLSearchParams, name: string): string[] {
  return params.getAll(name).filter(value => value !== '');
}

function page(code: OAuthErrorCode, description: string): AuthorizeOutcome {
  return { kind: 'page', error: new OAuthError(code, description) };
}

/** A repeated or unstorable state is not echoed. */
function returnableState(params: URLSearchParams): { state?: string } {
  const [state, ...others] = values(params, 'state');
  return state === undefined || others.length > 0 || !isStorable(state) ? {} : { state };
}

/** The request is stored as jsonb, which rejects NUL and half a surrogate pair. */
function isStorable(value: string): boolean {
  return value.length <= MAX_VALUE_LENGTH && !value.includes('\0') && value.isWellFormed();
}

/** Throws the `OAuthError` to send back to the redirect URI. */
function readRequest(
  received: URLSearchParams,
  client: OAuthClient,
  redirectUri: string,
): AuthorizationRequest {
  const params = sentOnce(received);
  checkParameters(params);
  const codeChallenge = readCodeChallenge(params);
  const scope = resolveScope(params.get('scope') ?? undefined, client);
  checkResource(params, client);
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
    ...optional('hintedSubject', readHintedSubject(params)),
  };
}

function checkParameters(params: URLSearchParams): void {
  // Checked first: with a request object the other parameters may all be inside it.
  if (params.has('request')) {
    throw new OAuthError('request_not_supported', 'The request parameter is not supported.');
  }
  if (params.has('request_uri')) {
    throw new OAuthError(
      'request_uri_not_supported',
      'The request_uri parameter is not supported.',
    );
  }
  const responseType = params.get('response_type');
  if (!responseType) throw new OAuthError('invalid_request', 'The response_type is missing.');
  if (responseType !== 'code') {
    throw new OAuthError('unsupported_response_type', 'Only response_type=code is supported.');
  }
  if ((params.get('response_mode') ?? 'query') !== 'query') {
    throw new OAuthError('invalid_request', 'Only response_mode=query is supported.');
  }
}

function readCodeChallenge(params: URLSearchParams): string {
  const challenge = params.get('code_challenge');
  if (!challenge || !isS256Challenge(challenge)) {
    throw new OAuthError('invalid_request', 'A PKCE code_challenge is required.');
  }
  if (params.get('code_challenge_method') !== 'S256') {
    throw new OAuthError('invalid_request', 'The code_challenge_method must be S256.');
  }
  return challenge;
}

function storable(params: URLSearchParams, name: string): string | undefined {
  const value = params.get(name) ?? undefined;
  if (value !== undefined && !isStorable(value)) {
    throw new OAuthError('invalid_request', 'A parameter is too long or contains a NUL character.');
  }
  return value;
}

/**
 * The `sub` of the `id_token_hint`. The token is not verified, so anybody can write one: that is
 * safe, because the hint never signs anybody in. It can only refuse a session that would
 * otherwise do. Only the `sub` is stored, so the token itself may be longer than a stored value.
 */
function readHintedSubject(params: URLSearchParams): string | undefined {
  const hint = params.get('id_token_hint');
  if (hint === null) return undefined;
  const sub = unverifiedSubject(hint);
  if (typeof sub !== 'string' || !isStorable(sub)) {
    throw new OAuthError('invalid_request', 'The id_token_hint is not an ID token.');
  }
  return sub;
}

function unverifiedSubject(token: string): unknown {
  try {
    const payload = Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8');
    return (JSON.parse(payload) as { sub?: unknown } | null)?.sub;
  } catch (error) {
    if (error instanceof SyntaxError) return undefined;
    throw error;
  }
}

/** How recent the user's login must be, from `prompt` and `max_age`. */
function readFreshness(
  params: URLSearchParams,
): Pick<AuthorizationRequest, 'prompt' | 'maxAgeSec'> {
  const prompts = new Set(params.get('prompt')?.split(' ').filter(Boolean));
  if (prompts.has('none') && prompts.size > 1) {
    throw new OAuthError('invalid_request', 'prompt=none cannot be combined with other values.');
  }
  const maxAge = params.get('max_age');
  if (maxAge !== null && !MAX_AGE.test(maxAge)) {
    throw new OAuthError('invalid_request', 'The max_age must be a number of seconds.');
  }
  const maxAgeSec = maxAge === null ? undefined : Number(maxAge);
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
