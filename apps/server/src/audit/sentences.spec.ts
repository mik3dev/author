import { describe, expect, it } from 'vitest';
import type { AuditRow } from './audit.reader.js';
import { type Action, ACTIONS } from './audit-event.js';
import { labelOf, linesOf, ownSentenceOf, resultOf } from './sentences.js';

const ADA = '00000000-0000-4000-8000-00000000000a';
const GRACE = '00000000-0000-4000-8000-00000000000b';

/** Something that Ada did to Grace. */
const rowOf = (fields: Partial<AuditRow> = {}): AuditRow => ({
  ...{ id: '1', at: new Date(0), ip: '10.0.0.8', action: 'logout', outcome: 'ok' },
  ...{ actorId: ADA, actorName: 'Ada', userId: GRACE, userName: 'Grace' },
  ...fields,
});
const byGrace = { actorId: GRACE, actorName: 'Grace' };
const byNobody = { actorId: undefined, actorName: undefined };
const failed = (action: Action, reason: string, fields: Partial<AuditRow> = {}) =>
  rowOf({ action, reason, outcome: 'failed', ...fields });

describe('the audit page', () => {
  it.each<[Action, string]>([
    ['setup.completed', 'Set up the server'],
    ['user.create', 'Created a user'],
    ['user.disable', 'Disabled a user'],
    ['user.enable', 'Enabled a user'],
    ['user.reset-password', 'Reset a password'],
    ['user.end-sessions', 'Closed the sessions of a user'],
    ['user.grant-admin', 'Made somebody an administrator'],
    ['user.revoke-admin', 'Removed an administrator'],
    ['user.grant-auditor', 'Made somebody an auditor'],
    ['user.revoke-auditor', 'Removed an auditor'],
    ['app.create', 'Created an app'],
    ['app.update', 'Changed an app'],
    ['app.delete', 'Deleted an app'],
    ['app.secret', 'Made a new client secret'],
    ['app.enable', 'Enabled an app'],
    ['app.disable', 'Disabled an app'],
    ['keys.rotated', 'Rotated the signing keys'],
    ['audit.exported', 'Exported events'],
    ['login.succeeded', 'Signed in'],
    ['app.sign-in', 'Signed in to an app'],
    ['password.changed', 'Chose a new password'],
    ['logout', 'Signed out'],
    ['login.failed', 'Sign-in failed'],
    ['refresh.reused', 'Refresh token used twice'],
    ['code.replayed', 'Sign-in code used twice'],
    ['console.refused', 'Refused a page of the console'],
    ['login.failures-skipped', 'Too many failed sign-ins: some of this hour are only in the log'],
  ])('says what %s is', (action, label) => {
    expect(labelOf(action)).toBe(label);
  });

  it('has a label of its own for every action', () => {
    expect(new Set(ACTIONS.map(labelOf)).size).toBe(ACTIONS.length);
  });

  it.each([
    ['unknown_user', 'Unknown account'],
    ['wrong_password', 'Wrong password'],
    ['disabled', 'Disabled account'],
    ['temporary_expired', 'Temporary password expired'],
    ['account_changed', 'Account changed meanwhile'],
    ['throttled', 'Too many attempts'],
    ['busy', 'Server busy'],
    ['reused', 'Used twice'],
    ['replayed', 'Used twice'],
    ['not_allowed', 'No access'],
    ['too_many', 'Not stored'],
  ])('says what %s is', (reason, result) => {
    expect(resultOf(failed('login.failed', reason))).toBe(result);
  });

  it('says OK', () => expect(resultOf(rowOf())).toBe('OK'));

  it.each(['user.rename', 'constructor', '__proto__'])(
    'shows the word of what it does not know: %s',
    word => {
      expect(labelOf(word as Action)).toBe(word);
      expect(resultOf(failed('login.failed', word))).toBe(word);
    },
  );
});

describe('the lines of an event', () => {
  it('say whom it is about', () => {
    expect(linesOf(rowOf())).toEqual(['of Grace']);
    expect(linesOf(rowOf({ userEmail: 'g@example.com' }))).toEqual(['of Grace (g@example.com)']);
    expect(linesOf(failed('login.failed', 'wrong_password', byNobody))).toEqual(['of Grace']);
  });

  it('are none when it is about who did it, or about nobody', () => {
    expect(linesOf(rowOf(byGrace))).toEqual([]);
    expect(linesOf(rowOf({ userId: undefined, userName: undefined }))).toEqual([]);
  });

  it('say that a user is not there', () => {
    expect(linesOf(rowOf({ userName: undefined }))).toEqual([`of an unknown user (${GRACE})`]);
  });

  const ofChanges = (action: Action, changes: unknown) =>
    linesOf(rowOf({ action, userId: undefined, userName: undefined, details: { changes } }));

  it('say what an edit changed', () => {
    expect(
      ofChanges('app.update', {
        name: { before: 'Notes', after: 'Facturación' },
        type: { before: 'web', after: 'public' },
        redirectUris: { before: ['https://a/', 'https://b/'], after: ['https://b/', 'https://c/'] },
        postLogoutRedirectUris: { before: [], after: ['https://x/', 'https://y/'] },
        audience: { before: 'https://api/', after: null },
        extraScopes: { before: ['read'], after: [] },
        refreshEnabled: { before: true, after: false },
      }),
    ).toEqual([
      'Name: Notes → Facturación',
      'Type: Web → SPA / native',
      'Redirect URIs: added https://c/',
      'Redirect URIs: removed https://a/',
      'Post-logout redirect URIs: added https://x/',
      'Post-logout redirect URIs: added https://y/',
      'API audience: https://api/ → None',
      'Extra scopes: removed read',
      'Issue refresh tokens: Yes → No',
    ]);
  });

  it('come in the order of the form, and not in the one of the database', () => {
    const change = { before: 'a', after: 'b' };
    expect(
      ofChanges('app.update', { new: change, type: change, audience: change, name: change }),
    ).toEqual(['Name: a → b', 'Type: a → b', 'API audience: a → b', 'new: a → b']);
  });

  it('say that a list has the same in another order', () => {
    expect(
      ofChanges('app.update', { redirectUris: { before: ['a', 'b'], after: ['b', 'a'] } }),
    ).toEqual(['Redirect URIs: in another order']);
  });

  it('say what a new app has, and what a deleted one had', () => {
    const fieldsAs = (side: 'before' | 'after') => ({
      name: { [side]: 'Notes' },
      redirectUris: { [side]: ['https://a/'] },
      postLogoutRedirectUris: { [side]: [] },
      audience: { [side]: null },
      refreshEnabled: { [side]: false },
    });
    expect(ofChanges('app.create', fieldsAs('after'))).toEqual([
      'Name: Notes',
      'Redirect URIs: added https://a/',
      'Issue refresh tokens: No',
    ]);
    expect(ofChanges('app.delete', fieldsAs('before'))).toEqual([
      'Name: Notes',
      'Redirect URIs: removed https://a/',
      'Issue refresh tokens: No',
    ]);
  });

  it('show the words of what the code does not know', () => {
    expect(
      ofChanges('app.update', {
        constructor: { before: 1, after: { a: 2 } },
        type: { before: 'web', after: 'toString' },
      }),
    ).toEqual(['Type: Web → toString', 'constructor: 1 → {"a":2}']);
  });

  it.each([
    ['unchanged', 'Nothing changed'],
    ['replaced', 'Somebody else signed in on that browser'],
    ['temporary', 'With a temporary password'],
    ['afterPasswordChange', 'After choosing a new password'],
  ])('say what this detail means, when it is so: %s', (detail, line) => {
    expect(linesOf(rowOf({ details: { sids: [], [detail]: true } }))).toEqual(['of Grace', line]);
    expect(linesOf(rowOf({ details: { [detail]: false } }))).toEqual(['of Grace']);
  });

  it('say that an edit changed nothing, and nothing else does', () => {
    expect(ofChanges('app.update', {})).toEqual(['Nothing changed']);
    expect(ofChanges('app.create', {})).toEqual([]);
  });

  it.each([null, 'x', 7, [], { name: null }, { name: 'x' }, { name: {} }])(
    'are none for changes that say nothing: %j',
    changes => expect(ofChanges('app.update', changes)).toEqual([]),
  );
});

describe('one’s own activity', () => {
  it.each<[Action, string, string]>([
    ['user.create', 'An administrator created your account', 'You created your account'],
    ['user.disable', 'An administrator disabled your account', 'You disabled your account'],
    ['user.enable', 'An administrator enabled your account', 'You enabled your account'],
    ['user.reset-password', 'An administrator reset your password', 'You reset your password'],
    ['user.end-sessions', 'An administrator closed your sessions', 'You closed your sessions'],
    [
      'user.grant-admin',
      'An administrator made you an administrator',
      'You made yourself an administrator',
    ],
    [
      'user.revoke-admin',
      'An administrator removed you as an administrator',
      'You removed yourself as an administrator',
    ],
    ['user.grant-auditor', 'An administrator made you an auditor', 'You made yourself an auditor'],
    [
      'user.revoke-auditor',
      'An administrator removed you as an auditor',
      'You removed yourself as an auditor',
    ],
  ])('says who did %s', (action, byAnother, byOneself) => {
    expect(ownSentenceOf(rowOf({ action }))).toBe(byAnother);
    expect(ownSentenceOf(rowOf({ action, ...byGrace }))).toBe(byOneself);
    expect(ownSentenceOf(rowOf({ action, ...byNobody, details: { recovery: true } }))).toBe(
      byAnother.replace('An administrator', 'Somebody with access to the database'),
    );
  });

  it('says that nothing changed', () => {
    const row = rowOf({ action: 'user.grant-admin', details: { unchanged: true } });
    expect(ownSentenceOf(row)).toBe('An administrator made you an administrator (nothing changed)');
  });

  const app = { appName: 'Notes', clientId: 'an-id' };
  it.each<[string, AuditRow]>([
    ['You set up this server', rowOf({ action: 'setup.completed', ...byNobody })],
    ['You exported your activity', rowOf({ action: 'audit.exported', ...byGrace })],
    ['Signed in', rowOf({ action: 'login.succeeded', ...byGrace })],
    ['Signed in to Notes', rowOf({ action: 'app.sign-in', ...byGrace, ...app })],
    ['Signed in to an-id', rowOf({ action: 'app.sign-in', ...byGrace, clientId: 'an-id' })],
    ['You chose a new password', rowOf({ action: 'password.changed', ...byGrace })],
    ['Signed out', rowOf({ ...byGrace, details: { sids: [] } })],
    ['Signed out of a session that had expired', rowOf({ ...byNobody, details: { sids: [] } })],
    [
      'Signed out: somebody else signed in on that browser',
      rowOf({ ...byNobody, details: { sids: [], replaced: true } }),
    ],
    ['Failed sign-in: wrong password', failed('login.failed', 'wrong_password', byNobody)],
    ['Failed sign-in: New_Reason', failed('login.failed', 'New_Reason', byNobody)],
    ['A refresh token for Notes was used twice', failed('refresh.reused', 'reused', app)],
    ['A sign-in code for Notes was used twice', failed('code.replayed', 'replayed', app)],
    ['You were refused a page of the console', failed('console.refused', 'not_allowed', byGrace)],
    ['user.rename', rowOf({ action: 'user.rename' as Action })],
  ])('says: %s', (sentence, row) => {
    expect(ownSentenceOf(row)).toBe(sentence);
  });
});
