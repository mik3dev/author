import type { OAuthClient } from './client.js';
import { OAuthError } from './errors.js';

/**
 * What a request really sends: an empty parameter counts as omitted, and a repeated one is an error
 * (RFC 6749 3.1 and 3.2). Also `resource`, which RFC 8707 lets repeat: an app has one audience.
 */
export function sentOnce(params: URLSearchParams): URLSearchParams {
  const sent = [...params].filter(([, value]) => value !== '');
  // Not `getAll` for each name: that is quadratic, and anyone can send thousands of names.
  if (new Set(sent.map(([name]) => name)).size < sent.length) {
    throw new OAuthError('invalid_request', 'A parameter is repeated.');
  }
  return new URLSearchParams(sent);
}

/** The `resource` of a request can only be the one that the app has. */
export function checkResource(
  params: URLSearchParams,
  { audience }: Pick<OAuthClient, 'audience'>,
): void {
  if ((params.get('resource') ?? audience) !== audience) {
    throw new OAuthError('invalid_target', 'The resource is not the audience of this application.');
  }
}
