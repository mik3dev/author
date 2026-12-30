import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { isS256Challenge, verifyPkce } from './pkce.js';

// RFC 7636 appendix B
const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
const challengeOf = (verifier: string) => createHash('sha256').update(verifier).digest('base64url');

describe('isS256Challenge', () => {
  it.each([
    [CHALLENGE, true],
    [CHALLENGE.slice(1), false],
    [`${CHALLENGE}a`, false],
    [`${CHALLENGE.slice(1)}=`, false],
    [`${CHALLENGE.slice(1)}+`, false],
    [`${CHALLENGE}\n`, false],
    ['', false],
  ])('%j: %s', (value, ok) => expect(isS256Challenge(value)).toBe(ok));
});

describe('verifyPkce', () => {
  it('matches the RFC vector', () => expect(verifyPkce(VERIFIER, CHALLENGE)).toBe(true));

  it.each(['x'.repeat(43), 'x'.repeat(128), `${'x'.repeat(39)}-._~`])('accepts verifier %s', v =>
    expect(verifyPkce(v, challengeOf(v))).toBe(true),
  );

  it.each([
    '',
    'short',
    'x'.repeat(42),
    'x'.repeat(129),
    'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjX!',
  ])('refuses verifier %s', v => expect(verifyPkce(v, challengeOf(v))).toBe(false));

  it.each(['', 'short', CHALLENGE.toLowerCase(), `${CHALLENGE}a`, VERIFIER, 'é'.repeat(43)])(
    'refuses challenge %s without throwing',
    challenge => expect(verifyPkce(VERIFIER, challenge)).toBe(false),
  );
});
