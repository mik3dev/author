import { describe, expect, it } from 'vitest';
import { formField } from './params.js';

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
