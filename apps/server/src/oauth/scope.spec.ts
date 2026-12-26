import { describe, expect, it } from 'vitest';
import { client } from '../../test/oauth-client.js';
import { OAuthError } from './errors.js';
import { OIDC_SCOPES, resolveScope } from './scope.js';

const invalidScope = expect.objectContaining({ code: 'invalid_scope' });

describe('resolveScope', () => {
  it('knows the four OIDC scopes', () =>
    expect(OIDC_SCOPES).toEqual(['openid', 'profile', 'email', 'offline_access']));

  it('drops unknown scopes and duplicates, keeps order', () =>
    expect(
      resolveScope('openid orders:read nope openid', client({ extraScopes: ['orders:read'] })),
    ).toEqual(['openid', 'orders:read']));

  it('gives public apps the same rules, ignoring repeated spaces', () =>
    expect(resolveScope(' email  openid ', client({ type: 'public' }))).toEqual([
      'email',
      'openid',
    ]));

  it('refuses when nothing is left', () => {
    expect(() => resolveScope('nope', client())).toThrow(OAuthError);
    expect(() => resolveScope(undefined, client())).toThrow(OAuthError);
    expect(() => resolveScope('', client())).toThrow(invalidScope);
    expect(() => resolveScope('   ', client())).toThrow(invalidScope);
  });

  it('does not echo the request in the error', () =>
    expect(() => resolveScope('s3cret', client())).toThrow(
      expect.objectContaining({ description: expect.not.stringContaining('s3cret') }),
    ));

  it('service apps get only extra scopes, all of them by default', () => {
    const c = client({ type: 'service', extraScopes: ['a', 'b'] });
    expect(resolveScope(undefined, c)).toEqual(['a', 'b']);
    expect(resolveScope('openid a', c)).toEqual(['a']);
  });

  it('treats an empty request of a service app as missing', () =>
    expect(resolveScope('', client({ type: 'service', extraScopes: ['a'] }))).toEqual(['a']));

  it('gives a service app without scopes an empty list, unless it asks for one', () => {
    const c = client({ type: 'service' });
    expect(resolveScope(undefined, c)).toEqual([]);
    expect(() => resolveScope('openid', c)).toThrow(invalidScope);
  });

  it('returns a copy of the app scopes', () => {
    const c = client({ type: 'service', extraScopes: ['a'] });
    expect(resolveScope(undefined, c)).not.toBe(c.extraScopes);
  });
});
