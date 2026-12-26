import type { OAuthClient } from './client.js';
import { OAuthError } from './errors.js';

export const OIDC_SCOPES = ['openid', 'profile', 'email', 'offline_access'] as const;

/** The scopes to grant, in the order asked for; unknown ones are dropped. */
export function resolveScope(requested: string | undefined, client: OAuthClient): string[] {
  const isService = client.type === 'service';
  // RFC 6749 3.2: a parameter without a value counts as omitted.
  if (isService && !requested) return [...new Set(client.extraScopes)];
  const allowed = new Set<string>(
    isService ? client.extraScopes : [...OIDC_SCOPES, ...client.extraScopes],
  );
  const granted = [...new Set(requested?.split(' '))].filter(scope => allowed.has(scope));
  if (granted.length === 0) {
    throw new OAuthError('invalid_scope', 'None of the requested scopes can be granted.');
  }
  return granted;
}
