import { describe, expect, it } from 'vitest';
import { client } from '../../test/oauth-client.js';
import {
  authorizationResponseUrl,
  isStillValid,
  nextStep,
  validateAuthorizeRequest,
  type AuthorizationRequest,
  type AuthorizeOutcome,
} from './authorize-request.js';
import type { OAuthClient } from './client.js';

const REDIRECT = 'https://app.example/cb';
const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
const web = client({ redirectUris: [REDIRECT], audience: 'https://api.example' });

type Change = Record<string, string | string[] | null>;

const valid = (): Record<string, string> => ({
  client_id: 'app',
  redirect_uri: REDIRECT,
  response_type: 'code',
  scope: 'openid profile',
  state: 'xyz',
  code_challenge: CHALLENGE,
  code_challenge_method: 'S256',
});

/** `null` removes a parameter, an array repeats it. */
function params(change: Change): URLSearchParams {
  const entries = Object.entries({ ...valid(), ...change }).flatMap(([name, value]) =>
    value === null ? [] : [value].flat().map((item): [string, string] => [name, item]),
  );
  return new URLSearchParams(entries);
}

function run(change: Change = {}, registered: OAuthClient = web): AuthorizeOutcome {
  return validateAuthorizeRequest(params(change), registered);
}

function accepted(change: Change = {}, registered = web): AuthorizationRequest {
  const outcome = run(change, registered);
  if (outcome.kind !== 'ok') throw new Error(`expected ok, got ${outcome.error.code}`);
  return outcome.request;
}

const redirected = (code: string, state: string | undefined = 'xyz') => ({
  kind: 'redirect',
  redirectUri: REDIRECT,
  state,
  error: expect.objectContaining({ code }),
});

describe('validateAuthorizeRequest', () => {
  it('returns the request to store', () =>
    expect(
      accepted({ nonce: 'n', login_hint: 'a@b.example', resource: 'https://api.example' }),
    ).toEqual({
      clientId: 'app',
      redirectUri: REDIRECT,
      state: 'xyz',
      nonce: 'n',
      codeChallenge: CHALLENGE,
      scope: ['openid', 'profile'],
      audience: 'https://api.example',
      loginHint: 'a@b.example',
    }));

  it.each([
    ['no client', {}, undefined],
    ['no client_id', { client_id: null }, web],
    ['an empty client_id', { client_id: '' }, web],
    ['unknown redirect', { redirect_uri: 'https://evil.example' }, web],
    ['no redirect', { redirect_uri: null }, web],
    ['an empty redirect', { redirect_uri: '' }, web],
    ['repeated client_id', { client_id: ['a', 'a'] }, web],
    ['repeated redirect_uri', { redirect_uri: [REDIRECT, REDIRECT] }, web],
    ['a service client', {}, client({ type: 'service', redirectUris: [REDIRECT] })],
  ])('shows a page for %s', (name, change: Change, registered: OAuthClient | undefined) => {
    const unknown = ['no client', 'no client_id', 'an empty client_id'].includes(name);
    expect(validateAuthorizeRequest(params(change), registered)).toEqual({
      kind: 'page',
      error: expect.objectContaining({ code: unknown ? 'invalid_client' : 'invalid_request' }),
    });
  });

  // A quadratic check takes many seconds here and blocks the event loop.
  it.each([
    ['empty', () => 'a&'.repeat(30_000)],
    ['distinct', () => Array.from({ length: 30_000 }, (_, i) => `p${i}=1`).join('&')],
  ])('handles 30,000 %s parameters in linear time', (_, extra) => {
    const query = new URLSearchParams(`${params({}).toString()}&${extra()}`);
    const startedAt = performance.now();
    expect(validateAuthorizeRequest(query, web).kind).toBe('ok');
    expect(performance.now() - startedAt).toBeLessThan(1000);
  });

  it.each([
    [{ response_type: 'token' }, 'unsupported_response_type'],
    [{ response_type: null }, 'invalid_request'],
    [{ code_challenge: null }, 'invalid_request'],
    [{ code_challenge: 'short' }, 'invalid_request'],
    [{ code_challenge_method: 'plain' }, 'invalid_request'],
    [{ code_challenge_method: null }, 'invalid_request'],
    [{ scope: 'nope' }, 'invalid_scope'],
    [{ scope: null }, 'invalid_scope'],
    [{ resource: 'https://other.example' }, 'invalid_target'],
    [{ resource: ['https://api.example', 'https://other.example'] }, 'invalid_request'],
    [{ resource: ['https://api.example', 'https://api.example'] }, 'invalid_request'],
    [{ prompt: 'none login' }, 'invalid_request'],
    [{ prompt: 'none consent' }, 'invalid_request'],
    [{ max_age: '-1' }, 'invalid_request'],
    [{ max_age: '1.5' }, 'invalid_request'],
    [{ max_age: '12345678901' }, 'invalid_request'],
    [{ request: 'x' }, 'request_not_supported'],
    [{ request_uri: 'x' }, 'request_uri_not_supported'],
    [{ response_mode: 'fragment' }, 'invalid_request'],
    [{ nonce: ['a', 'b'] }, 'invalid_request'],
    [{ display: ['page', 'page'] }, 'invalid_request'],
    [{ nonce: 'a\u0000' }, 'invalid_request'],
    [{ login_hint: '\u0000' }, 'invalid_request'],
    [{ nonce: 'a'.repeat(4097) }, 'invalid_request'],
    [{ login_hint: 'a'.repeat(4097) }, 'invalid_request'],
  ])('redirects %o with %s and keeps state', (change, code) =>
    expect(run(change)).toEqual(redirected(code)),
  );

  it.each<Change>([
    { state: ['a', 'b'] },
    { state: 'a\u0000' },
    { state: 'a'.repeat(4097) },
    { state: 'a'.repeat(4097), response_type: null }, // whatever the error is
  ])('redirects %o without state', change =>
    expect(run(change)).toStrictEqual({
      kind: 'redirect',
      redirectUri: REDIRECT,
      error: expect.objectContaining({ code: 'invalid_request' }),
    }),
  );

  it('accepts 4096 characters of state, nonce and login_hint', () => {
    const long = 'a'.repeat(4096);
    expect(accepted({ state: long, nonce: long, login_hint: long })).toMatchObject({
      state: long,
      nonce: long,
      loginHint: long,
    });
  });

  /** A token with these claims. Nobody verifies it: anybody can write one. */
  const hint = (claims: unknown): string =>
    `e30.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.x`;

  it('keeps only the user of an id_token_hint, however long the token is', () => {
    const request = accepted({ id_token_hint: hint({ sub: 'ada', other: 'x'.repeat(6000) }) });
    expect(request).toEqual({ ...accepted(), hintedSubject: 'ada' });
    expect(accepted({ id_token_hint: '' })).not.toHaveProperty('hintedSubject');
  });

  it.each([
    ['no token', 'x'],
    ['text in the place of the claims', 'e30.x.x'],
    ['claims that are no object', hint(null)],
    ['no sub', hint({ aud: 'app' })],
    ['a sub that is no text', hint({ sub: 5 })],
    ['a sub that cannot be stored', hint({ sub: 'a\0' })],
    ['a sub with half a character', hint({ sub: '\ud800' })],
    ['a sub that is too long', hint({ sub: 'a'.repeat(4097) })],
  ])('refuses an id_token_hint with %s', (_, id_token_hint) =>
    expect(run({ id_token_hint })).toEqual(redirected('invalid_request')),
  );

  it('refuses a resource when the app has no audience', () =>
    expect(run({ resource: 'https://api.example' }, client({ redirectUris: [REDIRECT] }))).toEqual(
      redirected('invalid_target'),
    ));

  it('ignores display, ui_locales, claims_locales, acr_values, unknown and empty parameters', () => {
    const request = accepted({
      display: 'popup',
      ui_locales: 'es',
      claims_locales: 'es',
      acr_values: '1',
      other: 'x',
      response_mode: 'query',
      request: '',
      nonce: '',
      max_age: '',
      prompt: '',
      resource: '',
      scope: ['', 'openid'],
    });
    expect(request).toStrictEqual({
      clientId: 'app',
      redirectUri: REDIRECT,
      state: 'xyz',
      codeChallenge: CHALLENGE,
      scope: ['openid'],
      audience: 'https://api.example',
    });
  });

  it('treats max_age=0 and prompt=select_account as prompt=login', () => {
    expect(accepted({ prompt: 'select_account' }).prompt).toBe('login');
    expect(accepted({ prompt: 'consent login' }).prompt).toBe('login');
    const zero = accepted({ max_age: '0' });
    expect(zero.prompt).toBe('login');
    expect(zero).not.toHaveProperty('maxAgeSec');
    expect(accepted({ prompt: 'none', max_age: '0' })).toMatchObject({
      prompt: 'none',
      maxAgeSec: 0,
    });
  });

  it('keeps max_age and ignores consent and unknown prompts', () => {
    expect(accepted({ max_age: '300' }).maxAgeSec).toBe(300);
    expect(accepted({ prompt: 'consent other' })).not.toHaveProperty('prompt');
    expect(accepted({ prompt: 'none' }).prompt).toBe('none');
  });
});

describe('isStillValid', () => {
  const app = client({
    type: 'public',
    redirectUris: [REDIRECT, 'http://127.0.0.1/cb'],
    audience: 'https://api.example',
    extraScopes: ['notes:read', 'notes:write'],
  });
  const stored = accepted({ scope: 'openid notes:read' }, app);

  it.each([
    ['nothing changed', {}, true],
    ['what it does not use changed', { extraScopes: ['notes:read'], refreshEnabled: false }, true],
    ['the redirect URI is gone', { redirectUris: ['https://app.example/other'] }, false],
    ['the audience changed', { audience: 'https://api.example/' }, false],
    ['the audience is gone', { audience: null }, false],
    ['one of its scopes is gone', { extraScopes: ['notes:write'] }, false],
  ])('%s: %s', (_, change: Partial<OAuthClient>, valid) =>
    expect(isStillValid(stored, { ...app, ...change })).toBe(valid),
  );

  it('keeps the free port of a loopback redirect URI', () => {
    const request = accepted({ redirect_uri: 'http://127.0.0.1:51004/cb' }, app);
    expect(isStillValid(request, app)).toBe(true);
    expect(isStillValid(request, { ...app, redirectUris: [REDIRECT] })).toBe(false);
  });
});

describe('authorizationResponseUrl', () => {
  const issuer = 'https://auth.example';

  it('keeps an existing query string', () => {
    const url = new URL(
      authorizationResponseUrl('https://app.example/cb?tenant=a', issuer, {
        code: 'c',
        state: 's&1',
      }),
    );
    expect(Object.fromEntries(url.searchParams)).toEqual({
      tenant: 'a',
      code: 'c',
      state: 's&1',
      iss: issuer,
    });
  });

  it.each([
    ['com.example.app:/cb', 'com.example.app:/cb?code=c&iss=https%3A%2F%2Fauth.example'],
    ['https://App.example', 'https://App.example?code=c&iss=https%3A%2F%2Fauth.example'],
    ['https://a.example/?q=%20', 'https://a.example/?q=%20&code=c&iss=https%3A%2F%2Fauth.example'],
    ['https://a.example/cb?', 'https://a.example/cb?code=c&iss=https%3A%2F%2Fauth.example'],
  ])('appends to %s as registered, without undefined values', (uri, expected) =>
    expect(authorizationResponseUrl(uri, issuer, { code: 'c', state: undefined })).toBe(expected),
  );
});

describe('nextStep', () => {
  const request = accepted();
  const waiting = { app: web, createdAtMs: 1000, confirmedSid: null };

  // Created at 1000.
  it.each([
    [{}, undefined, 1000, 'login'],
    [{}, 500, 1000, 'issue'],
    [{ prompt: 'none' }, undefined, 1000, 'login_required'],
    [{ prompt: 'none' }, 500, 1000, 'issue'],
    [{ prompt: 'login' }, 999, 1000, 'login'],
    [{ prompt: 'login' }, 1000, 1000, 'issue'], // logged in after the request was made
    [{ maxAgeSec: 1 }, -500, 1000, 'login'],
    [{ maxAgeSec: 10 }, 500, 1000, 'issue'],
    [{ maxAgeSec: 1 }, 0, 1000, 'issue'], // exactly max_age old is not older than it
    [{ prompt: 'none', maxAgeSec: 1 }, -500, 1000, 'login_required'],
    // A login 5 seconds old, for a max_age of 1: what counts is that it came after the request.
    [{ maxAgeSec: 1 }, 1000, 6000, 'issue'],
    [{ maxAgeSec: 1 }, 999, 6000, 'login'],
    [{ prompt: 'login', maxAgeSec: 1 }, 1000, 6000, 'issue'],
    [{ prompt: 'login', maxAgeSec: 10 }, 999, 1000, 'login'], // recent enough, but not asked again
    [{ prompt: 'none', maxAgeSec: 0 }, 999, 1000, 'login_required'],
  ] as const)('%o with login at %s, now %s: %s', (change, authTimeMs, nowMs, step) => {
    const session = authTimeMs === undefined ? undefined : { authTimeMs, userId: 'ada', sid: 's' };
    const pending = { ...waiting, request: { ...request, ...change } };
    expect(nextStep(pending, session, nowMs)).toBe(step);
  });

  // The hint is about Ada.
  it.each([
    [{}, 'ada', 500, null, 'issue'],
    [{ prompt: 'login' }, 'ada', 500, null, 'login'],
    [{ prompt: 'login' }, 'ada', 1000, null, 'issue'],
    [{}, 'bob', 500, null, 'login'],
    [{ prompt: 'none' }, 'bob', 500, null, 'login_required'],
    [{}, 'bob', 1000, null, 'login'], // after the request was made, but for something else
    [{}, 'bob', 1000, 's', 'login_required'],
    [{ prompt: 'login' }, 'bob', 1000, 's', 'login_required'],
  ] as const)(
    '%o with a hint, and %s signed in at %s, for the request in %s: %s',
    (change, userId, authTimeMs, confirmedSid, step) => {
      const hinted = { ...request, ...change, hintedSubject: 'ada' };
      const session = { userId, authTimeMs, sid: 's' };
      expect(nextStep({ ...waiting, confirmedSid, request: hinted }, session, 1000)).toBe(step);
    },
  );

  // RFC 8252 8.6: any program on the computer can take the place of such an app.
  it.each([
    ['public', 'com.example.app:/cb', {}, 500, null, 'confirm'],
    ['public', 'http://127.0.0.1:51004/cb', {}, 500, null, 'confirm'],
    ['public', 'http://localhost:5173/cb', {}, 500, null, 'confirm'],
    ['public', 'com.example.app:/cb', {}, 500, 's', 'issue'],
    ['public', 'com.example.app:/cb', {}, 500, 'of another session', 'confirm'],
    // After the request was made, but for something else: a program can keep a request ready.
    ['public', 'com.example.app:/cb', {}, 1000, null, 'confirm'],
    ['public', 'com.example.app:/cb', { prompt: 'login' }, 1000, null, 'confirm'],
    ['public', 'com.example.app:/cb', { prompt: 'login' }, 1000, 's', 'issue'],
    ['public', 'com.example.app:/cb', { prompt: 'none' }, 500, null, 'interaction_required'],
    ['public', 'com.example.app:/cb', { prompt: 'none' }, 1000, null, 'interaction_required'],
    ['public', 'com.example.app:/cb', { prompt: 'none' }, 1000, 's', 'issue'],
    // Yes to the app is not a password.
    ['public', 'com.example.app:/cb', { prompt: 'login' }, 500, 's', 'login'],
    ['public', 'com.example.app:/cb', { maxAgeSec: 0 }, 500, 's', 'login'],
    ['public', 'com.example.app:/cb', { prompt: 'none' }, undefined, null, 'login_required'],
    ['public', 'com.example.app:/cb', { hintedSubject: 'bob' }, 500, null, 'login'],
    ['public', 'https://app.example/cb', {}, 500, null, 'issue'],
    ['public', 'HTTPS://app.example/cb', {}, 500, null, 'issue'],
    ['web', 'http://localhost:3001/callback', {}, 500, null, 'issue'],
    ['web', 'http://localhost:3001/callback', { prompt: 'none' }, 500, null, 'issue'],
  ] as const)(
    'a %s app at %s, %o, login at %s, confirmed in %s: %s',
    (type, redirectUri, change, authTimeMs, confirmedSid, step) => {
      const app = client({ type, redirectUris: [redirectUri] });
      const session = authTimeMs && { userId: 'ada', authTimeMs, sid: 's' };
      const pending = { app, createdAtMs: 1000, confirmedSid };
      const asked = { ...request, redirectUri, ...change };
      expect(nextStep({ ...pending, request: asked }, session, 1000)).toBe(step);
    },
  );
});
