export type AppType = 'web' | 'public' | 'service';

/** What the protocol rules need to know about a registered app. */
export interface OAuthClient {
  clientId: string;
  type: AppType;
  redirectUris: readonly string[];
  postLogoutRedirectUris: readonly string[];
  audience: string | null;
  extraScopes: readonly string[];
  refreshEnabled: boolean;
}
