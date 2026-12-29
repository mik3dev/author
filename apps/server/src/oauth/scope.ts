import type { OAuthClient } from './client.js';
import { OAuthError } from './errors.js';

export const OIDC_SCOPES = ['openid', 'profile', 'email', 'offline_access'] as const;

/** Everything the app may ever be granted. */
export function allowedScopes(client: OAuthClient): ReadonlySet<string> {
  return new Set(
    client.type === 'service' ? client.extraScopes : [...OIDC_SCOPES, ...client.extraScopes],
  );
}

/**
 * The scopes to grant, in the order asked for; unknown ones are dropped. Without any the answer has
 * no `scope`, which means "all that you asked for" (RFC 6749 5.1): only for a service that asks for
 * nothing and has nothing.
 */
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

/** A refresh may name fewer scopes than were granted, but none besides them (RFC 6749 6). */
export function refuseWiderScope(requested: string | undefined, granted: readonly string[]): void {
  const asked = requested?.split(' ').filter(Boolean) ?? [];
  if (asked.some(scope => !granted.includes(scope))) {
    throw new OAuthError('invalid_scope', 'The scope is wider than the one that was granted.');
  }
}
