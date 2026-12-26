import { describe, expect, it } from 'vitest';
import { client } from '../../test/oauth-client.js';
import type { AppType } from './client.js';

describe('OAuthClient', () => {
  it('has the three app types of the design', () => {
    const types: readonly AppType[] = ['web', 'public', 'service'];
    expect(types.map(type => client({ type }).type)).toEqual(types);
  });
});
