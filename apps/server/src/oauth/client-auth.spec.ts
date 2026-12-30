import { describe, expect, it } from 'vitest';
import { parseClientAuth } from './client-auth.js';

const base64 = (value: string) => Buffer.from(value).toString('base64');
const basic = (userPass: string) => `Basic ${base64(userPass)}`;
const body = (params: Record<string, string> = {}) => new URLSearchParams(params);
const invalidClient = expect.objectContaining({ code: 'invalid_client' });
const invalidRequest = expect.objectContaining({ code: 'invalid_request' });

describe('parseClientAuth', () => {
  it('decodes Basic credentials as form-encoded', () =>
    expect(parseClientAuth(basic('a%3Ab:s%2Bx'), body())).toEqual({
      clientId: 'a:b',
      secret: 's+x',
      method: 'basic',
    }));

  it('decodes + as a space and splits on the first colon', () =>
    expect(parseClientAuth(basic('a+b:c:d+e'), body())).toEqual({
      clientId: 'a b',
      secret: 'c:d e',
      method: 'basic',
    }));

  it('reads the scheme name in any case', () =>
    expect(parseClientAuth(`bAsIc ${base64('a:s')}`, body())).toMatchObject({ method: 'basic' }));

  it('reads credentials from the body', () =>
    expect(parseClientAuth(undefined, body({ client_id: 'a', client_secret: 's' }))).toEqual({
      clientId: 'a',
      secret: 's',
      method: 'post',
    }));

  it('identifies a public client by client_id alone', () => {
    const none = { clientId: 'a', method: 'none' };
    expect(parseClientAuth(undefined, body({ client_id: 'a' }))).toStrictEqual(none);
    // RFC 6749 §3.2: a parameter without a value counts as omitted
    expect(parseClientAuth(undefined, body({ client_id: 'a', client_secret: '' }))).toStrictEqual(
      none,
    );
  });

  it('accepts Basic with the same client_id in the body', () =>
    expect(parseClientAuth(basic('a:s'), body({ client_id: 'a' }))).toMatchObject({
      clientId: 'a',
      method: 'basic',
    }));

  it('refuses a body client_id that differs from the Basic one', () =>
    expect(() => parseClientAuth(basic('a:s'), body({ client_id: 'b' }))).toThrow(invalidRequest));

  it('refuses two methods at once', () =>
    expect(() =>
      parseClientAuth(basic('a:s'), body({ client_id: 'a', client_secret: 's' })),
    ).toThrow(invalidRequest));

  it.each(['client_id=a&client_id=a', 'client_id=a&client_secret=s&client_secret=s'])(
    'refuses a repeated parameter: %s',
    query =>
      expect(() => parseClientAuth(undefined, new URLSearchParams(query))).toThrow(invalidRequest),
  );

  it.each([
    ['another scheme', 'Bearer abc'],
    ['an empty header', ''],
    ['no credentials', 'Basic'],
    ['bad base64', 'Basic !!!!'],
    ['truncated base64', `Basic ${base64('a:secret').slice(0, -1)}`],
    ['no colon', basic('abc')],
    ['bad percent-encoding in the id', basic('%zz:s')],
    ['bad percent-encoding in the secret', basic('a:%')],
    ['an empty client_id', basic(':s')],
  ])('refuses %s', (_, header) =>
    expect(() => parseClientAuth(header, body({ client_id: 'a' }))).toThrow(invalidClient),
  );

  it('refuses a request without client_id', () => {
    expect(() => parseClientAuth(undefined, body())).toThrow(invalidClient);
    expect(() => parseClientAuth(undefined, body({ client_secret: 's' }))).toThrow(invalidClient);
  });

  // Postgres rejects NUL in text, which would surface as a 500
  it.each([
    ['NUL in the body client_id', undefined, { client_id: 'a\u0000' }],
    ['a newline in the body secret', undefined, { client_id: 'a', client_secret: 's\n' }],
    ['DEL in the body client_id', undefined, { client_id: 'a\u007f' }],
    ['NUL in the Basic client_id', basic('a%00:s'), {}],
    ['a raw NUL in the Basic secret', basic('a:s\u0000'), {}],
    ['NUL in a body client_id beside Basic', basic('a:s'), { client_id: 'a\u0000' }],
  ])('refuses %s', (_, header, params) =>
    expect(() => parseClientAuth(header, body(params))).toThrow(invalidClient),
  );
});
