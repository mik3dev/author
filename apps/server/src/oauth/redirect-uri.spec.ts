import { describe, expect, it } from 'vitest';
import { client } from '../../test/oauth-client.js';
import { isRegistrableRedirectUri, matchesRedirectUri, withParams } from './redirect-uri.js';

const long = (length: number) => 'https://app.example/'.padEnd(length, 'a');

describe('isRegistrableRedirectUri', () => {
  it.each([
    ['https://app.example/cb', 'web', true],
    ['http://localhost:3001/callback', 'web', true],
    ['http://127.0.0.1/cb', 'public', true],
    ['com.example.app:/cb', 'public', true],
    ['com.example.app:/cb', 'web', false],
    ['myapp:/cb', 'public', false],
    ['http://app.example/cb', 'web', false],
    ['https://app.example/cb#x', 'web', false],
    ['https://*.example/cb', 'web', false],
    ['https://user:pw@app.example/cb', 'web', false],
    ['javascript:alert(1)', 'public', false],
    ['/cb', 'web', false],
  ] as const)('registrable %s for %s: %s', (uri, type, ok) =>
    expect(isRegistrableRedirectUri(uri, type)).toBe(ok),
  );

  it.each([
    ['https://app.example:8443/cb?x=1', 'public', true],
    ['http://[::1]:8/cb', 'web', true],
    ['https://app.example/a@b?c=*', 'web', true],
    ['https://app.example/cb#', 'web', false],
    ['https://app.example/cb ', 'web', false],
    [' https://app.example/cb', 'web', false],
    ['https://app.example/c\tb', 'web', false],
    ['https://app.example/cb\n', 'web', false],
    ['https://app.example/c\u0000b', 'web', false],
    ['https://app.example/c\u007fb', 'web', false],
    ['https:\\\\app.example\\cb', 'web', false],
    ['https://app.example/cañón', 'web', false],
    ['https://аpp.example/cb', 'web', false],
    ['https://%2A.example/cb', 'web', false],
    ['https://@app.example/cb', 'web', false],
    ['com.example.app://user@host/cb', 'public', false],
    ['https:app.example/cb', 'web', false],
    ['https:/app.example/cb', 'web', false],
    ['https:///app.example/cb', 'web', false],
    ['http://127.1/cb', 'web', false],
    ['http://127.0.0.1.evil.example/cb', 'web', false],
    ['http://localhost.evil.example/cb', 'web', false],
    ['https://app.example:99999/cb', 'web', false],
    ['https://app.example/cb', 'service', false],
    ['https://[2001:db8::1]:8443/cb', 'web', true],
    ['https://a;sandbox/cb', 'web', false],
    ['https://a"b.example/cb', 'web', false],
    ["https://a'b.example/cb", 'web', false],
    ['https://app%2Eexample/cb', 'web', false],
    ['https://app.example:/cb', 'web', false],
    ['https://app.example;/cb', 'web', false],
    ['com.example.app://@host/cb', 'public', false],
    ['com.example.app:/a@b', 'public', true],
    ['com.example.app://host/cb?u=a@b', 'public', true],
    ['HTTP://127.0.0.1/cb', 'public', false],
    ['Http://localhost/cb', 'web', false],
  ] as const)('registrable %j for %s: %s', (uri, type, ok) =>
    expect(isRegistrableRedirectUri(uri, type)).toBe(ok),
  );

  it.each(['code', 'state', 'iss', 'error', 'error_description', 'error_uri', 'c%6Fde'])(
    'refuses a query that already has %s: the app would read it before the real one',
    name => {
      expect(isRegistrableRedirectUri(`https://app.example/cb?a=1&${name}=x`, 'web')).toBe(false);
      expect(isRegistrableRedirectUri(`https://app.example/cb?${name}`, 'web')).toBe(false);
      expect(isRegistrableRedirectUri(`com.example.app:/cb?${name}=x`, 'public')).toBe(false);
      expect(isRegistrableRedirectUri(`https://app.example/${name}?x=${name}`, 'web')).toBe(true);
    },
  );

  it('accepts 2000 characters and refuses 2001', () => {
    expect(isRegistrableRedirectUri(long(2000), 'web')).toBe(true);
    expect(isRegistrableRedirectUri(long(2001), 'web')).toBe(false);
  });
});

describe('matchesRedirectUri', () => {
  it.each([
    ['public', 'http://127.0.0.1/cb', 'http://127.0.0.1:51004/cb', true],
    ['public', 'http://[::1]/cb', 'http://[::1]:8/cb', true],
    ['public', 'http://localhost/cb', 'http://localhost:51004/cb', false],
    ['web', 'http://127.0.0.1/cb', 'http://127.0.0.1:9/cb', false],
    ['web', 'https://app.example/cb', 'https://app.example/cb/', false],
    ['web', 'https://app.example/cb', 'https://APP.example/cb', false],
    ['public', 'http://127.0.0.1/cb', 'http://127.0.0.1:9/other', false],
    ['web', 'https://app.example/cb', 'https://app.example/cb', true],
    ['public', 'http://127.0.0.1:1/cb?a=1', 'http://127.0.0.1:2/cb?a=1', true],
    ['public', 'http://127.0.0.1:1/cb', 'http://127.0.0.1/cb', true],
    ['public', 'http://127.0.0.1/cb?a=1', 'http://127.0.0.1:9/cb?a=2', false],
    ['public', 'http://127.0.0.1/cb', 'http://[::1]:9/cb', false],
    ['public', 'https://127.0.0.1/cb', 'https://127.0.0.1:9/cb', false],
    ['public', 'http://127.0.0.1/cb', 'http://127.0.0.1:99999/cb', false],
    ['public', 'http://127.0.0.1/cb', 'http://127.0.0.1:/cb', false],
    ['public', 'http://127.0.0.1/cb', 'http://127.0.0.1:9@evil.example/cb', false],
    ['public', 'http://127.0.0.1/cb', 'http://127.0.0.1:9/cb#x', false],
    ['public', 'http://127.0.0.1/cb', 'http://127.0.0.1:9/a/../cb', false],
  ] as const)('%s registered %s, requested %s: %s', (type, reg, req, ok) =>
    expect(matchesRedirectUri(req, client({ type, redirectUris: [reg] }))).toBe(ok),
  );

  it('matches any of the registered URIs, and none when there are none', () => {
    const redirectUris = ['https://a.example/cb', 'https://b.example/cb'];
    expect(matchesRedirectUri('https://b.example/cb', client({ redirectUris }))).toBe(true);
    expect(matchesRedirectUri('https://b.example/cb', client())).toBe(false);
  });
});

describe('withParams', () => {
  it.each([
    ['https://a.example/out', 'https://a.example/out?state=a+%26b'],
    ['https://A.example?q=%20', 'https://A.example?q=%20&state=a+%26b'],
    ['https://a.example/out?', 'https://a.example/out?state=a+%26b'],
    ['com.example.app:/out', 'com.example.app:/out?state=a+%26b'],
  ])('adds to %s what is defined, and nothing when nothing is', (uri, expected) => {
    expect(withParams(uri, { state: 'a &b', other: undefined })).toBe(expected);
    expect(withParams(uri, { state: undefined })).toBe(uri);
    expect(withParams(uri, {})).toBe(uri);
  });
});
