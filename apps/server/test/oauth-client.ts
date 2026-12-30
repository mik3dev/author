import type { OAuthClient } from '../src/oauth/client.js';

export function client(overrides: Partial<OAuthClient> = {}): OAuthClient {
  return {
    clientId: 'app',
    type: 'web',
    redirectUris: [],
    postLogoutRedirectUris: [],
    audience: null,
    extraScopes: [],
    refreshEnabled: true,
    ...overrides,
  };
}
