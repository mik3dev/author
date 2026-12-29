export type OAuthErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'unauthorized_client'
  | 'unsupported_grant_type'
  | 'invalid_scope'
  | 'invalid_target'
  | 'unsupported_response_type'
  | 'login_required'
  | 'interaction_required'
  | 'request_not_supported'
  | 'request_uri_not_supported';

export class OAuthError extends Error {
  constructor(
    readonly code: OAuthErrorCode,
    /** Shown to callers and users: fixed text, never built from input. */
    readonly description: string,
  ) {
    super(description);
    this.name = 'OAuthError';
  }
}
