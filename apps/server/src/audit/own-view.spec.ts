import { describe, expect, it } from 'vitest';
import { type Action, ACTIONS } from './audit-event.js';
import type { AuditRow } from './audit.reader.js';
import { ownView } from './own-view.js';

const ADA = '00000000-0000-4000-8000-00000000000a';
const GRACE = '00000000-0000-4000-8000-00000000000b';

/** What any event about Grace says. */
const ABOUT = {
  ...{ id: '7', at: new Date(0), outcome: 'ok' as const },
  ...{ userId: GRACE, userName: 'Grace', userEmail: 'grace@example.com' },
};
/** Who did it, from which session and where. */
const DONE = { sid: 'a-sid', ip: '10.0.0.8' };
const byAda = { actorId: ADA, actorName: 'Ada', actorEmail: 'ada@example.com' };
const byGrace = { actorId: GRACE, actorName: 'Grace', actorEmail: 'grace@example.com' };
const rowOf = (action: Action, fields: Partial<AuditRow> = {}): AuditRow => ({
  ...{ ...ABOUT, action, ...DONE, details: { any: 'thing' } },
  ...fields,
});

describe('an event as its user may see it', () => {
  it.each(ACTIONS)('never has the details, nor anything of another one who did it: %s', action => {
    expect(ownView(rowOf(action, byAda))).toEqual({ ...ABOUT, action });
  });

  it('has all the rest when they did it themselves', () => {
    const app = { clientId: 'an-id', appName: 'Notes' };
    expect(ownView(rowOf('app.sign-in', { ...byGrace, ...app }))).toEqual({
      ...{ ...ABOUT, action: 'app.sign-in', ...DONE, ...byGrace, ...app },
    });
  });

  it('has the address of a sign-in that failed, whoever tried', () => {
    const failed = { outcome: 'failed', reason: 'wrong_password' } as const;
    expect(ownView(rowOf('login.failed', { ...failed, sid: undefined }))).toEqual({
      ...{ ...ABOUT, action: 'login.failed', ...failed, ip: DONE.ip },
    });
  });

  it('has the session and the address of their own logout', () => {
    const row = rowOf('logout', { ...byGrace, details: { sids: ['a-sid'] } });
    expect(ownView(row)).toEqual({ ...ABOUT, action: 'logout', ...DONE, ...byGrace });
  });

  it.each([
    ['somebody else signed in on that browser', { replaced: true }],
    ['the session had expired, and anybody may have pressed the button', {}],
  ])('has neither when %s', (_, details) => {
    const row = rowOf('logout', { details: { sids: ['a-sid'], ...details } });
    expect(ownView(row)).toEqual({ ...ABOUT, action: 'logout' });
  });

  it.each(['refresh.reused', 'code.replayed'] as const)(
    'has no address when an app asked, because it is not that of the user: %s',
    action => {
      const app = { clientId: 'an-id', appName: 'Notes' };
      const failed = { outcome: 'failed', reason: 'reused' } as const;
      expect(ownView(rowOf(action, { ...app, ...failed, sid: undefined }))).toEqual({
        ...{ ...ABOUT, action, ...app, ...failed },
      });
    },
  );

  // A column that comes later must be let through on purpose.
  it('has nothing that it does not know', () => {
    const row = { ...rowOf('login.succeeded', byGrace), userAgent: 'x' };
    expect(ownView(row)).not.toHaveProperty('userAgent');
  });

  it('leaves the event as it was', () => {
    const row = Object.freeze(rowOf('user.disable', byAda));
    ownView(row);
    expect(row).toEqual(rowOf('user.disable', byAda));
  });
});
