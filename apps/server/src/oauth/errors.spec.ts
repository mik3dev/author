import { describe, expect, it } from 'vitest';
import { OAuthError } from './errors.js';

describe('OAuthError', () => {
  it('carries the RFC code and the description, also as the message', () => {
    const error = new OAuthError('invalid_scope', 'No scope can be granted.');
    expect(error).toBeInstanceOf(Error);
    expect(error).toMatchObject({
      name: 'OAuthError',
      code: 'invalid_scope',
      description: 'No scope can be granted.',
      message: 'No scope can be granted.',
    });
  });
});
