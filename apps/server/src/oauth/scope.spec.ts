import { describe, expect, it } from 'vitest';
import { client } from '../../test/oauth-client.js';
import { OAuthError } from './errors.js';
import { OIDC_SCOPES, refuseWiderScope, resolveScope } from './scope.js';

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

  it('gives a service app that has no scopes an empty list: its token needs none', () => {
    const none = client({ type: 'service' });
    for (const requested of [undefined, '']) expect(resolveScope(requested, none)).toEqual([]);
  });

  it('refuses a service app when it asks for scopes and nothing is left', () => {
    const none = client({ type: 'service' });
    const some = client({ type: 'service', extraScopes: ['a'] });
    expect(() => resolveScope('openid', none)).toThrow(invalidScope);
    expect(() => resolveScope('openid nope', some)).toThrow(invalidScope);
    expect(() => resolveScope('   ', some)).toThrow(invalidScope);
  });

  it('returns a copy of the app scopes', () => {
    const c = client({ type: 'service', extraScopes: ['a'] });
    expect(resolveScope(undefined, c)).not.toBe(c.extraScopes);
  });
});

describe('refuseWiderScope', () => {
  const granted = ['openid', 'notes:read'];

  it.each([undefined, '', 'openid', 'notes:read openid', ' openid  notes:read '])(
    'accepts %j',
    requested => expect(() => refuseWiderScope(requested, granted)).not.toThrow(),
  );

  it.each(['email', 'openid notes:write', 'openid nope', 'OPENID', 'openid,notes:read'])(
    'refuses %j',
    requested => expect(() => refuseWiderScope(requested, granted)).toThrow(invalidScope),
  );
});
