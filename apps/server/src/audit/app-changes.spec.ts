import { describe, expect, it } from 'vitest';
import { appInput } from '../../test/apps.js';
import type { AppRecord } from '../apps/apps.repository.js';
import { changesOf } from './app-changes.js';

const input = appInput({ extraScopes: ['notes:read'] });
const app: AppRecord = {
  ...input,
  clientId: '00000000-0000-4000-8000-000000000000',
  secretHash: 'hash-of-the-secret',
  disabled: false,
  createdAt: new Date(0),
};
/** What the form can set, each with another value than that of `app`. */
const other = {
  name: 'Other',
  type: 'public',
  redirectUris: [...input.redirectUris, 'https://app.example/other'],
  postLogoutRedirectUris: ['https://app.example/bye'],
  audience: 'https://api.example',
  extraScopes: [],
  refreshEnabled: false,
} as const;

describe('changesOf', () => {
  it('has only what a new app is now, in all its fields', () => {
    expect(changesOf(undefined, app)).toStrictEqual({
      name: { after: 'App' },
      type: { after: 'web' },
      redirectUris: { after: input.redirectUris },
      postLogoutRedirectUris: { after: [] },
      audience: { after: null },
      extraScopes: { after: ['notes:read'] },
      refreshEnabled: { after: true },
    });
  });

  it('has only what a deleted app was, in all its fields', () => {
    expect(changesOf(app, undefined)).toStrictEqual({
      name: { before: 'App' },
      type: { before: 'web' },
      redirectUris: { before: input.redirectUris },
      postLogoutRedirectUris: { before: [] },
      audience: { before: null },
      extraScopes: { before: ['notes:read'] },
      refreshEnabled: { before: true },
    });
  });

  it.each(Object.entries(other))('has just the field that differs: %s', (field, after) => {
    const before = app[field as keyof typeof other];
    expect(changesOf(app, { ...app, [field]: after })).toStrictEqual({
      [field]: { before, after },
    });
  });

  it('compares lists by their content', () => {
    const same = structuredClone(app);
    expect(same.redirectUris).not.toBe(app.redirectUris);
    expect(changesOf(app, same)).toStrictEqual({});
  });

  it('says nothing of what the form does not set, above all the secret', () => {
    const rest = { secretHash: 'another-hash', disabled: true, createdAt: new Date(1) };
    expect(changesOf(app, { ...app, ...rest })).toStrictEqual({});
    for (const changes of [changesOf(undefined, app), changesOf(app, undefined)]) {
      expect(JSON.stringify(changes)).not.toMatch(/secret|hash/i);
    }
  });
});
