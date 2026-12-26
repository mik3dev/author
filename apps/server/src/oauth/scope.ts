import type { OAuthClient } from './client.js';
import { OAuthError } from './errors.js';

export const OIDC_SCOPES = ['openid', 'profile', 'email', 'offline_access'] as const;

/** Everything the app may ever be granted. */
export function allowedScopes(client: OAuthClient): ReadonlySet<string> {
  return new Set(
    client.type === 'service' ? client.extraScopes : [...OIDC_SCOPES, ...client.extraScopes],
  );
}

/** The scopes to grant, in the order asked for; unknown ones are dropped. */
export function resolveScope(requested: string | undefined, client: OAuthClient): string[] {
  const allowed = allowedScopes(client);
  // RFC 6749 3.2: a parameter without a value counts as omitted.
  if (client.type === 'service' && !requested) return [...allowed];
  const granted = [...new Set(requested?.split(' '))].filter(scope => allowed.has(scope));
  if (granted.length === 0) {
    throw new OAuthError('invalid_scope', 'None of the requested scopes can be granted.');
  }
  return granted;
}
