import { describe, expect, it } from 'vitest';
import { type AppInput, isAudience, parseAppInput } from './app-input.js';

type Form = Record<string, unknown>;

const web: Form = {
  name: 'My app',
  type: 'web',
  redirectUris: 'https://app.example/cb',
  postLogoutRedirectUris: '',
  audience: '',
  extraScopes: '',
  refreshEnabled: 'on',
};
// Without the URI fields: the form of a service app has none.
const service: Form = {
  name: 'Worker',
  type: 'service',
  audience: 'https://api.example',
  extraScopes: '',
};

const baseOf = ({ type }: Form): Form => (type === 'service' ? service : web);

function errorsOf(form: Form): Partial<Record<keyof AppInput, string>> {
  const parsed = parseAppInput({ ...baseOf(form), ...form });
  return parsed.ok ? {} : parsed.errors;
}

function valueOf(form: Form): AppInput {
  const parsed = parseAppInput({ ...baseOf(form), ...form });
  return parsed.ok ? parsed.value : expect.unreachable(JSON.stringify(parsed.errors));
}

const lines = (count: number, item: (i: number) => string) =>
  Array.from({ length: count }, (_, i) => item(i)).join('\n');

describe('parseAppInput', () => {
  it('validates by type', () => {
    expect(errorsOf({ type: 'web', redirectUris: '' })).toHaveProperty('redirectUris');
    expect(errorsOf({ type: 'public', redirectUris: ' \n ' })).toHaveProperty('redirectUris');
    expect(errorsOf({ type: 'service', audience: '' })).toHaveProperty('audience');
    expect(errorsOf({ type: 'web', audience: 'not a uri' })).toHaveProperty('audience');
    expect(errorsOf({ type: 'web', extraScopes: 'openid' })).toHaveProperty('extraScopes');
    expect(errorsOf({ type: 'web', redirectUris: 'com.example.app:/cb' })).toHaveProperty(
      'redirectUris',
    );
    expect(errorsOf({ type: 'public', redirectUris: 'com.example.app:/cb' })).toEqual({});
  });

  it('returns what the form says', () => {
    expect(
      valueOf({
        name: '  My app ',
        redirectUris:
          ' https://app.example/cb\r\n\r\nhttp://localhost:3001/cb\thttps://app.example/cb ',
        postLogoutRedirectUris: 'https://app.example/bye',
        audience: ' https://API.example/v1/ ',
        extraScopes: 'notes:read notes:write\nnotes:read',
      }),
    ).toEqual({
      name: 'My app',
      type: 'web',
      redirectUris: ['https://app.example/cb', 'http://localhost:3001/cb'],
      postLogoutRedirectUris: ['https://app.example/bye'],
      audience: 'https://API.example/v1/', // compared byte for byte: never normalized
      extraScopes: ['notes:read', 'notes:write'],
      refreshEnabled: true,
    });
    expect(valueOf({ audience: '' }).audience).toBeNull();
  });

  it('reads refreshEnabled as a checkbox', () => {
    expect(valueOf({ refreshEnabled: undefined }).refreshEnabled).toBe(false);
    expect(valueOf({ refreshEnabled: 'on' }).refreshEnabled).toBe(true);
  });

  // Read as empty, it would change the app without a word: no audience means the issuer's.
  it.each(['redirectUris', 'postLogoutRedirectUris', 'audience', 'extraScopes'])(
    'refuses a form where %s does not arrive exactly once',
    field => {
      expect(Object.keys(errorsOf({ [field]: undefined }))).toEqual([field]);
      expect(Object.keys(errorsOf({ [field]: [web[field], web[field]] }))).toEqual([field]);
      expect(Object.keys(errorsOf({ [field]: undefined, type: 'spa' })).sort()).toEqual(
        [field, 'type'].sort(),
      );
    },
  );

  it('needs the fields of a service app once too, but not those of the URIs', () => {
    expect(errorsOf(service)).toEqual({});
    expect(Object.keys(errorsOf({ ...service, extraScopes: undefined }))).toEqual(['extraScopes']);
    expect(Object.keys(errorsOf({ ...service, audience: undefined }))).toEqual(['audience']);
  });

  it('gives a service app no URIs and no refresh tokens, whatever the form says', () => {
    expect(
      valueOf({
        ...service,
        redirectUris: 'not a uri',
        postLogoutRedirectUris: 'https://app.example/bye',
        refreshEnabled: 'on',
      }),
    ).toEqual({
      name: 'Worker',
      type: 'service',
      redirectUris: [],
      postLogoutRedirectUris: [],
      audience: 'https://api.example',
      extraScopes: [],
      refreshEnabled: false,
    });
  });

  it('checks every URI of both lists', () => {
    const bad = 'https://app.example/cb http://app.example/cb';
    const taken = 'https://app.example/cb?code=1';
    for (const uris of [bad, taken]) {
      expect(Object.keys(errorsOf({ redirectUris: uris }))).toEqual(['redirectUris']);
      expect(Object.keys(errorsOf({ postLogoutRedirectUris: uris }))).toEqual([
        'postLogoutRedirectUris',
      ]);
    }
  });

  it('accepts 20 different URIs, and refuses 21', () => {
    const uris = (count: number) => lines(count, i => `https://app.example/${i}`);
    expect(valueOf({ redirectUris: `${uris(20)}\n${uris(20)}` }).redirectUris).toHaveLength(20);
    expect(errorsOf({ redirectUris: uris(21) })).toHaveProperty('redirectUris');
    expect(errorsOf({ postLogoutRedirectUris: uris(21) })).toHaveProperty('postLogoutRedirectUris');
  });

  it.each([
    ['50 scopes', lines(50, i => `s${i}`), true],
    ['51 scopes', lines(51, i => `s${i}`), false],
    ['100 characters', 'a'.repeat(100), true],
    ['101 characters', 'a'.repeat(101), false],
    ['every kind of character', '!#[]~', true],
    ['a quote', 'a"b', false],
    ['a backslash', 'a\\b', false],
    ['a control character', 'a\u0000b', false],
    ['not ASCII', 'años', false],
    ['offline_access', 'notes offline_access', false],
    ['another case of a reserved name', 'OpenID', true],
  ])('extra scopes, %s: %s', (_, extraScopes, ok) => {
    expect(Object.keys(errorsOf({ extraScopes }))).toEqual(ok ? [] : ['extraScopes']);
  });

  it.each([
    [{ name: '' }, 'name'],
    [{ name: 'x'.repeat(101) }, 'name'],
    [{ name: 'a\u0000' }, 'name'],
    [{ name: ['a', 'b'] }, 'name'],
    [{ type: 'spa' }, 'type'],
    [{ type: undefined }, 'type'],
    [{ type: ['web', 'web'] }, 'type'],
  ])('refuses %j', (change, field) => {
    expect(Object.keys(errorsOf(change))).toEqual([field]);
  });

  it('reports every field at once, without repeating the input', () => {
    const errors = errorsOf({
      name: '',
      redirectUris: 'bad-uri',
      postLogoutRedirectUris: 'bad-uri',
      audience: 'bad-audience',
      extraScopes: 'bad\\scope',
    });
    expect(Object.keys(errors).sort()).toEqual([
      'audience',
      'extraScopes',
      'name',
      'postLogoutRedirectUris',
      'redirectUris',
    ]);
    expect(Object.values(errors).join()).not.toContain('bad');
  });
});

describe('isAudience', () => {
  it.each([
    ['https://api.example', true],
    ['http://localhost:3001/api', true],
    ['urn:example:api', true],
    ['https://api.example/?v=1', true],
    [`https://a.example/${'a'.repeat(1982)}`, true],
    [`https://a.example/${'a'.repeat(1983)}`, false],
    ['https://api.example/#x', false],
    ['https://api.example/#', false],
    ['/api', false],
    ['api', false],
    ['https://', false],
    ['https://api.example/a b', false],
    ['https://api.example/ñ', false],
    ['https://api.example/\u0000', false],
    ['https://api.example/a"b', false],
    ['C:\\api', false],
    ['', false],
  ])('%j: %s', (value, ok) => {
    expect(isAudience(value)).toBe(ok);
  });
});
