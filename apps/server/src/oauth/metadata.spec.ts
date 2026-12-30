import { describe, expect, it } from 'vitest';
import { providerMetadata } from './metadata.js';

describe('providerMetadata', () => {
  it('publishes the metadata', () =>
    expect(providerMetadata('https://a.example')).toEqual({
      issuer: 'https://a.example',
      authorization_endpoint: 'https://a.example/authorize',
      token_endpoint: 'https://a.example/token',
      userinfo_endpoint: 'https://a.example/userinfo',
      revocation_endpoint: 'https://a.example/revoke',
      end_session_endpoint: 'https://a.example/end-session',
      jwks_uri: 'https://a.example/.well-known/jwks.json',
      response_types_supported: ['code'],
      response_modes_supported: ['query'],
      grant_types_supported: ['authorization_code', 'refresh_token', 'client_credentials'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
      revocation_endpoint_auth_methods_supported: [
        'client_secret_basic',
        'client_secret_post',
        'none',
      ],
      code_challenge_methods_supported: ['S256'],
      claims_supported: [
        'sub',
        'iss',
        'aud',
        'exp',
        'iat',
        'auth_time',
        'amr',
        'nonce',
        'sid',
        'name',
        'email',
        'email_verified',
      ],
      authorization_response_iss_parameter_supported: true,
      request_parameter_supported: false,
      request_uri_parameter_supported: false,
    }));
});
