import { describe, expect, it } from 'vitest';
import { parseName } from './parse-name.js';

describe('parseName', () => {
  it.each([
    ['  Ada Lovelace ', 'Ada Lovelace'],
    ['a'.repeat(100), 'a'.repeat(100)],
    ['a'.repeat(101), undefined],
    ['   ', undefined],
    ['Ada\nLovelace', undefined],
    [undefined, undefined],
  ])('%j: %j', (value, expected) => {
    expect(parseName(value)).toBe(expected);
  });
});
