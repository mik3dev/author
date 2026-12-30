import * as client from 'openid-client';

/** A page about a login that did not work. */
export interface Failure {
  status: number;
  title: string;
  text: string;
  /** What author said, when it said something. */
  error?: string;
  description?: string;
  /** Offers a new login with the credentials that the demo still has. */
  again?: boolean;
}

export const STALE_LOGIN: Failure = {
  status: 400,
  title: 'This login is no longer current',
  text: 'The demo is not waiting for this answer: it was used already, it is from an earlier attempt, or the demo was restarted. Start the login again.',
};

const WRONG_CLIENT =
  'author did not accept the client credentials. Check the client secret (leave it empty only for a public app, of type SPA / native) and the client ID.';

/** The exchange worked, and `/userinfo` did not. Its cause is what openid-client or `fetch` threw. */
export class UserInfoError extends Error {}

/** `fetch` rejects with a TypeError of this message when nothing answers. */
const unreachable = (error: unknown): boolean =>
  (error instanceof TypeError && error.message === 'fetch failed') ||
  (error instanceof client.ClientError && error.code === 'OAUTH_TIMEOUT');

/** author does not take the refresh token any more: signed out, revoked or expired. */
export const isSessionEnd = (error: unknown): boolean =>
  error instanceof client.ResponseBodyError && error.error === 'invalid_grant';

/** The page for whatever a request to author threw during a login or a refresh. */
export function failureOf(error: unknown, during: 'login' | 'refresh' = 'login'): Failure {
  if (during === 'refresh' && isSessionEnd(error)) {
    return {
      status: 400,
      title: 'Your session ended in author',
      text: 'author does not accept the refresh token any more, so the demo has dropped its tokens. You need a new login.',
      error: 'invalid_grant',
      again: true,
    };
  }
  if (
    error instanceof client.AuthorizationResponseError ||
    error instanceof client.ResponseBodyError
  ) {
    return {
      status: 400,
      title: `The ${during} failed`,
      text: error.error === 'invalid_client' ? WRONG_CLIENT : 'author answered with an error.',
      error: error.error,
      description: error.error_description,
    };
  }
  if (error instanceof UserInfoError) {
    return {
      status: 502,
      title: 'The login could not be completed',
      text: 'author signed you in, but it did not tell the demo who you are: its /userinfo endpoint refused the request, or gave no answer that the demo can use. Try again, and check the logs of both.',
    };
  }
  if (unreachable(error)) {
    return {
      status: 502,
      title: 'author cannot be reached',
      text: 'The demo got no answer from author. Check that it is running, then try again.',
    };
  }
  return {
    status: 502,
    title: `The ${during} could not be completed`,
    text: 'The answer from author was not what the demo expects. Check the address of the issuer, and the logs of both.',
  };
}

/** For the log: the code of an error and nothing else, as its message may quote the request. */
export function codeOf(error: unknown): string {
  if (error instanceof UserInfoError) return `/userinfo ${codeOf(error.cause)}`;
  if (
    error instanceof client.AuthorizationResponseError ||
    error instanceof client.ResponseBodyError
  ) {
    // Not the description: it is text from outside.
    return /^[a-z_]{1,64}$/.test(error.error) ? error.error : 'unknown_error';
  }
  // A failed `fetch` says why in its cause: ECONNREFUSED, ENOTFOUND.
  const { code, name, cause } = error as { code?: unknown; name?: unknown; cause?: unknown };
  return String(code ?? (cause as { code?: unknown } | undefined)?.code ?? name ?? 'unknown_error');
}
