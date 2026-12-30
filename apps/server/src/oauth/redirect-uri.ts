import type { AppType, OAuthClient } from './client.js';

const MAX_LENGTH = 2000;
// Printable ASCII without space or backslash: `new URL` silently strips or rewrites the rest.
const SAFE_CHARACTERS = /^[\x21-\x5b\x5d-\x7e]+$/;
// Matched on the raw string: `new URL` also accepts `https:host` and reads `127.1` as loopback.
// Only real host characters: the origin ends up in a CSP header, where `;` starts a directive.
const HTTPS = /^https:\/\/(?:[a-z0-9.-]+|\[[0-9a-f:.]+\])(?::\d+)?(?:[/?]|$)/i;
// Case-sensitive, like the loopback port exception below.
const LOOPBACK_HTTP = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?]|$)/;
// `new URL` drops an empty userinfo, so `scheme://@host` needs the raw string too.
const USERINFO = /^[^:/?]+:\/\/[^/?]*@/;
// The loopback IP literals whose port a native app cannot choose in advance (RFC 8252 7.3).
const PORT_OF_LOOPBACK_IP = /^(http:\/\/(?:127\.0\.0\.1|\[::1\]))(?::\d+)?(?=[/?]|$)/;
// What the authorization response adds. An app reads the first one it finds, so a registered one
// would hide the real one.
const RESPONSE_PARAMETERS = ['code', 'state', 'iss', 'error', 'error_description', 'error_uri'];

export function isRegistrableRedirectUri(uri: string, type: AppType): boolean {
  if (type === 'service' || uri.length > MAX_LENGTH) return false;
  // `url.hash` is empty for a bare `#`, so the raw string is checked.
  if (!SAFE_CHARACTERS.test(uri) || uri.includes('#') || !URL.canParse(uri)) return false;
  if (USERINFO.test(uri)) return false;
  const url = new URL(uri);
  if (url.hostname.includes('*')) return false;
  if (RESPONSE_PARAMETERS.some(name => url.searchParams.has(name))) return false;
  if (url.protocol === 'https:') return HTTPS.test(uri);
  if (url.protocol === 'http:') return LOOPBACK_HTTP.test(uri);
  // A private-use scheme is a reversed domain name, which `javascript:` or `data:` are not.
  return type === 'public' && url.protocol.includes('.');
}

export function matchesRedirectUri(requested: string, client: OAuthClient): boolean {
  if (client.redirectUris.includes(requested)) return true;
  if (client.type !== 'public' || !isRegistrableRedirectUri(requested, client.type)) return false;
  const portless = withoutLoopbackPort(requested);
  return client.redirectUris.some(registered => withoutLoopbackPort(registered) === portless);
}

/** Appended as text: parsing and re-serializing would change what the app registered. */
export function withParams(uri: string, params: Record<string, string | undefined>): string {
  const defined = Object.entries(params).filter(
    (entry): entry is [string, string] => entry[1] !== undefined,
  );
  if (defined.length === 0) return uri;
  const separator = !uri.includes('?') ? '?' : /[?&]$/.test(uri) ? '' : '&';
  return `${uri}${separator}${new URLSearchParams(defined).toString()}`;
}

function withoutLoopbackPort(uri: string): string {
  return uri.replace(PORT_OF_LOOPBACK_IP, '$1');
}
