import type { Request } from 'express';
import { describe, expect, it } from 'vitest';
import { formField, paramsOf } from './params.js';

describe('formField', () => {
  it.each([
    [{ a: 'x' }, 'x'],
    [{ a: '' }, ''],
    [{ a: ['x', 'y'] }, undefined],
    [{}, undefined],
    [undefined, undefined],
    [Object.create({ a: 'inherited' }), undefined],
  ])('%j', (body, expected) => {
    expect(formField(body, 'a')).toBe(expected);
  });
});

describe('paramsOf', () => {
  const FORM = 'application/x-www-form-urlencoded';
  const request = (method: string, url: string, body?: unknown, type = FORM) =>
    ({ method, originalUrl: url, body, is: (t: string) => (t === type ? t : false) }) as Request;
  const pairsOf = (req: Request) => [...paramsOf(req)];

  it('reads the raw query of a GET, with repeated values', () => {
    const url = '/authorize?a=1&b=x%20y&a=2&c[d]=3&c%5Bd%5D=4&e=a+b&f';
    expect(pairsOf(request('GET', url, { a: 'body' }))).toEqual([
      ['a', '1'],
      ['b', 'x y'],
      ['a', '2'],
      ['c[d]', '3'],
      ['c[d]', '4'],
      ['e', 'a b'],
      ['f', ''],
    ]);
    expect(pairsOf(request('HEAD', '/authorize?a=1'))).toEqual([['a', '1']]);
    expect(pairsOf(request('GET', '/authorize'))).toEqual([]);
    expect(pairsOf(request('GET', '/authorize?a=1?b'))).toEqual([['a', '1?b']]);
  });

  it('reads only the form body of a POST, with repeated values', () => {
    const body = { a: ['1', '2'], b: 'x' };
    expect(pairsOf(request('POST', '/authorize?a=query', body))).toEqual([
      ['a', '1'],
      ['a', '2'],
      ['b', 'x'],
    ]);
    expect(pairsOf(request('POST', '/authorize?a=query'))).toEqual([]);
    expect(pairsOf(request('POST', '/authorize', { a: 'x' }, 'application/json'))).toEqual([]);
  });
});
