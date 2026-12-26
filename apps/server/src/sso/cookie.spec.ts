import type { Request, Response } from 'express';
import { describe, expect, it, vi } from 'vitest';
import type { ServerConfig } from '../config.js';
import { clearSsoCookie, readSsoCookie, setSsoCookie } from './cookie.js';

const secure = { secureCookies: true } as ServerConfig;
const loopback = { secureCookies: false } as ServerConfig;

const read = (cookie: string | undefined, config = loopback) =>
  readSsoCookie({ headers: { cookie } } as Request, config);

describe('readSsoCookie', () => {
  it.each([
    ['author=abc', 'abc'],
    ['other=1; author=abc; last=2', 'abc'],
    ['other=1;\tauthor=abc', 'abc'],
    ['author=a=b', 'a=b'],
    [undefined, undefined],
    ['', undefined],
    ['author', undefined],
    ['Author=abc', undefined],
    ['xauthor=abc; authorx=abc', undefined],
    ['__Host-author=abc', undefined],
  ])('%j: %j', (header, expected) => {
    expect(read(header)).toBe(expected);
  });

  it('counts a cookie that comes twice as none', () => {
    expect(read('author=abc; author=def')).toBeUndefined();
    expect(read('author=abc; author=abc')).toBeUndefined();
  });

  it('reads only the prefixed name when cookies are secure', () => {
    expect(read('__Host-author=abc; author=def', secure)).toBe('abc');
    expect(read('author=def', secure)).toBeUndefined();
  });

  it('does not take a name with exotic spaces for the prefixed one', () => {
    // A browser lets any subdomain set these: for it, they do not start with `__Host-`.
    expect(read('\u00a0__Host-author=evil', secure)).toBeUndefined();
    expect(read('\u00a0__Host-author=evil; __Host-author=abc', secure)).toBe('abc');
  });
});

describe('setSsoCookie and clearSsoCookie', () => {
  const attributes = { httpOnly: true, sameSite: 'lax', path: '/' };

  it.each([
    [secure, '__Host-author', true],
    [loopback, 'author', false],
  ])('%j: %s', (config, name, isSecure) => {
    const res = { cookie: vi.fn(), clearCookie: vi.fn() };
    setSsoCookie(res as unknown as Response, config, 'value');
    clearSsoCookie(res as unknown as Response, config);
    const options = { ...attributes, secure: isSecure };
    expect(res.cookie).toHaveBeenCalledExactlyOnceWith(name, 'value', options);
    expect(res.clearCookie).toHaveBeenCalledExactlyOnceWith(name, options);
  });
});
