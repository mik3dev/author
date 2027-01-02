import { parse } from 'node:querystring';
import { BadRequestException } from '@nestjs/common';
import { describe, expect, it } from 'vitest';
import { ACTIONS } from './audit-event.js';
import { parseBefore, parseFilter, typedOf } from './audit-filter.js';

const ID = '0f8fad5b-d9cb-469f-a165-70867728950e';
const EMPTY = { user: '', app: '', action: '', from: '', to: '' };
const day = (date: string) => new Date(`${date}T00:00:00Z`);

describe('a search', () => {
  it.each([
    ['has no filter without parameters', {}, {}],
    ['has no filter for an empty field', EMPTY, {}],
    ['has a user', { user: ID }, { user: ID }],
    ['has an app', { app: ID }, { app: ID }],
    [
      'has whole days',
      { from: '2026-12-01', to: '2027-01-01' },
      {
        from: day('2026-12-01'),
        until: day('2027-01-02'),
      },
    ],
    [
      'has one day',
      { from: '2027-01-01', to: '2027-01-01' },
      {
        from: day('2027-01-01'),
        until: day('2027-01-02'),
      },
    ],
    ['knows leap years', { from: '2028-02-29' }, { from: day('2028-02-29') }],
    [
      'takes the first and the last day',
      { from: '2000-01-01', to: '2999-12-31' },
      {
        from: day('2000-01-01'),
        until: day('3000-01-01'),
      },
    ],
  ])('%s', (_, params, filter) => {
    expect(parseFilter(params)).toEqual({ ok: true, filter, typed: { ...EMPTY, ...params } });
  });

  it('can be for each action', () => {
    for (const action of ACTIONS) {
      expect(parseFilter({ action })).toMatchObject({ ok: true, filter: { action } });
    }
  });

  it('has all its filters together, and ignores what is none', () => {
    const typed = { user: ID, app: ID, action: 'logout', from: '2027-01-01', to: '2027-01-31' };
    expect(parseFilter({ ...typed, before: '7', page: '2' })).toEqual({
      ok: true,
      typed,
      filter: {
        ...{ user: ID, app: ID, action: 'logout' },
        ...{ from: day('2027-01-01'), until: day('2027-02-01') },
      },
    });
  });

  it.each([
    ['user', 'x'],
    ['user', `${ID}0`],
    ['user', ID.toUpperCase()], // finds its events, but is no choice of the list
    ['user', ' '],
    ['app', 'x'],
    ['app', `${ID}\0`],
    ['action', 'x'],
    ['action', 'constructor'],
    ['action', 'Logout'],
    ['from', 'x'],
    ['from', '2027-02-30'],
    ['from', '2027-02-29'],
    ['from', '2027-13-01'],
    ['from', '1999-12-31'],
    ['from', '3000-01-01'],
    ['from', '2027-1-1'],
    ['from', '2027-01-01T00:00'],
    ['to', '2027-02-30'],
    ['to', '+002027-01-01'],
  ])('has an error for a wrong %s: %j', (field, value) => {
    const parsed = parseFilter({ [field]: value });
    expect(parsed).toEqual({
      ok: false,
      errors: { [field]: expect.any(String) },
      typed: { ...EMPTY, [field]: value },
    });
  });

  it('does not end before it starts', () => {
    const typed = { ...EMPTY, from: '2027-01-02', to: '2027-01-01' };
    expect(parseFilter(typed)).toEqual({ ok: false, errors: { to: expect.any(String) }, typed });
  });

  it('has one error for each wrong field', () => {
    const parsed = parseFilter({ user: 'x', app: 'x', action: 'x', from: 'x', to: 'x' });
    expect(Object.keys(parsed.ok ? {} : parsed.errors)).toEqual(Object.keys(EMPTY));
  });

  // Both parsers that Express has: one gives an array or an object, the other keeps the brackets.
  it.each(['user', 'app', 'action', 'from', 'to'])('refuses more than one %s', field => {
    for (const params of [
      ...[{ [field]: ['', ''] }, { [field]: [ID] }, { [field]: { a: ID } }],
      ...[parse(`${field}=&${field}=`), parse(`${field}[]=${ID}`), parse(`${field}[a]=${ID}`)],
    ]) {
      expect(parseFilter(params), JSON.stringify(params)).toEqual({
        ok: false,
        errors: { [field]: expect.any(String) },
        typed: EMPTY,
      });
    }
  });
});

describe('the event that a page goes on from', () => {
  it.each(['0', '1', '9007199254740993', '9223372036854775807'])('can be %s', before => {
    expect(parseBefore({ before })).toBe(before);
  });

  it('can be none', () => {
    expect(parseBefore({ user: ID })).toBeUndefined();
  });

  it.each([
    ...['', 'x', '-1', '1.5', '1e3', ' 1', '0x1', '٣', '9223372036854775808'],
    ...['10000000000000000000', ['1', '2'], ['1'], { a: '1' }],
  ])('cannot be %j', before => {
    expect(() => parseBefore({ before })).toThrow(BadRequestException);
  });

  it('cannot have brackets', () => {
    expect(() => parseBefore(parse('before[]=1'))).toThrow(BadRequestException);
  });
});

describe('the filters that an event has', () => {
  const asStored = (filter: object): object => JSON.parse(JSON.stringify(filter));

  it.each([
    {},
    { user: ID, app: ID, action: 'logout', from: '2027-01-01', to: '2027-01-31' },
    { to: '2999-12-31' },
    { from: '2028-02-29', to: '2028-02-29' },
  ])('are what was typed: %j', typed => {
    const parsed = parseFilter(typed);
    expect(typedOf(asStored(parsed.ok ? parsed.filter : {}))).toEqual(typed);
  });

  it.each([
    { user: 7, app: null, action: ['logout'] },
    { user: '', country: 'es' },
    ...['x', 'x 1', 7, '2027-01-01', '2027-02-30T00:00:00.000Z', '2027-01-01T10:00:00.000Z'].map(
      until => ({ from: until, until }),
    ),
    { from: '-271821-04-20T00:00:00.000Z', until: '-271821-04-20T00:00:00.000Z' },
  ])('are left out when they are none: %j', filters => {
    expect(typedOf(filters)).toEqual({});
  });
});
