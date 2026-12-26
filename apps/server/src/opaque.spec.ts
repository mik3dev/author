import { describe, expect, it } from 'vitest';
import { newOpaque, sha256Hex } from './opaque.js';

describe('opaque values', () => {
  it('is 43 base64url characters and never repeats', () => {
    expect(newOpaque()).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(newOpaque()).not.toBe(newOpaque());
  });

  it('hashes to SHA-256 hex', () => {
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });
});
