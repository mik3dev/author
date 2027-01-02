import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { beforeEach, describe, expect, it } from 'vitest';
import { addEvent } from '../../test/audit.js';
import { usePgTestDb } from '../../test/test-db.js';
import { UsersRepository } from '../users/users.repository.js';
import { AuditReader, type Search } from './audit.reader.js';

const db = usePgTestDb();
const ADA = randomUUID();
const GRACE = randomUUID();
const NOTES = randomUUID();

let pool: Pool;
let reader: AuditReader;
beforeEach(async () => {
  pool = await db.freshPool();
  reader = new AuditReader(pool);
});

const add = async (fields?: Parameters<typeof addEvent>[1]): Promise<string> =>
  (await addEvent(pool, fields)).id;
const addMany = async (count: number): Promise<string[]> => {
  const ids: string[] = [];
  for (let i = 0; i < count; i++) ids.push(await add());
  return ids.reverse();
};
const idsOf = async (search: Search): Promise<string[]> =>
  (await reader.page(search, 50)).rows.map(({ id }) => id);

describe('the pages of a search', () => {
  it('have every event once, the newest first, also when new ones arrive in between', async () => {
    const ids = await addMany(120);
    const sizes: number[] = [];
    const seen: string[] = [];
    let before: string | undefined;
    do {
      const { rows, older } = await reader.page({}, 50, before);
      sizes.push(rows.length);
      seen.push(...rows.map(({ id }) => id));
      before = older;
      await addMany(3);
    } while (before !== undefined);
    expect(sizes).toEqual([50, 50, 20]);
    expect(seen).toEqual(ids);
  });

  it('have no older one when the last is full', async () => {
    const ids = await addMany(4);
    const first = await reader.page({}, 2);
    expect(first).toMatchObject({ rows: [{ id: ids[0] }, { id: ids[1] }], older: ids[1] });
    const last = await reader.page({}, 2, first.older);
    expect(last.rows).toHaveLength(2);
    expect(last).not.toHaveProperty('older');
  });

  it('go by the id, and not by the time', async () => {
    const first = await add({ at: new Date('2027-01-02') });
    const second = await add({ at: new Date('2027-01-01') });
    expect(await idsOf({})).toEqual([second, first]);
  });

  it('keep ids that no number holds', async () => {
    await pool.query('ALTER TABLE audit_events ALTER id RESTART WITH 9223372036854775805');
    const ids = await addMany(3);
    expect(ids[0]).toBe('9223372036854775807');
    expect(await reader.page({}, 1, ids[0])).toMatchObject({
      rows: [{ id: ids[1] }],
      older: ids[1],
    });
  });
});

describe('a filter', () => {
  it('for a user finds what they did and what was done to them, each once', async () => {
    const did = await add({ actor_id: ADA, user_id: GRACE });
    const undergone = await add({ actor_id: GRACE, user_id: ADA });
    const alone = await add({ user_id: ADA });
    const both = await add({ actor_id: ADA, user_id: ADA });
    await add({ actor_id: GRACE, user_id: GRACE });
    await add();
    expect(await idsOf({ user: ADA })).toEqual([both, alone, undergone, did]);
    const first = await reader.page({ user: ADA }, 2);
    expect(first).toMatchObject({ rows: [{ id: both }, { id: alone }], older: alone });
    expect((await reader.page({ user: ADA }, 2, alone)).rows).toHaveLength(2);
  });

  it('for days counts both of them', async () => {
    const at = (time: string) => add({ at: new Date(time) });
    await at('2026-12-31T23:59:59.999Z');
    const first = await at('2027-01-01T00:00:00Z');
    const last = await at('2027-01-02T23:59:59.999Z');
    await at('2027-01-03T00:00:00Z');
    const days = { from: new Date('2027-01-01'), until: new Date('2027-01-03') };
    expect(await idsOf(days)).toEqual([last, first]);
    expect(await idsOf({ from: days.from })).toHaveLength(3);
    expect(await idsOf({ until: days.until })).toHaveLength(3);
  });

  it('adds to the others', async () => {
    const wanted = {
      ...{ actor_id: ADA, user_id: GRACE, client_id: NOTES, action: 'logout' },
      at: new Date('2027-01-01T12:00:00Z'),
    };
    const found = await add(wanted);
    for (const other of [
      ...[{ actor_id: GRACE }, { client_id: randomUUID() }, { action: 'login.succeeded' }],
      ...[{ at: new Date('2026-12-31') }, { at: new Date('2027-01-02') }],
    ]) {
      await add({ ...wanted, ...other });
    }
    const day = { from: new Date('2027-01-01'), until: new Date('2027-01-02') };
    expect(await idsOf({ user: ADA, app: NOTES, action: 'logout', ...day })).toEqual([found]);
    expect(await idsOf({ app: NOTES })).toHaveLength(5);
    expect(await idsOf({ action: 'logout' })).toHaveLength(5);
  });
});

describe('one’s own events', () => {
  it('are never those where one is only the actor', async () => {
    await add({ actor_id: ADA, user_id: GRACE });
    await add({ actor_id: ADA });
    const undergone = await add({ actor_id: GRACE, user_id: ADA });
    const own = await add({ actor_id: ADA, user_id: ADA });
    expect(await idsOf({ ownOf: ADA })).toEqual([own, undergone]);
    expect(await reader.newest({ ownOf: ADA })).toBe(own);
  });
});

describe('an event', () => {
  it('has the names and the emails as they are now, and nothing for what it does not say', async () => {
    const users = new UsersRepository(pool);
    const input = { passwordHash: 'x', isAdmin: false, mustChangePassword: false };
    const ada = await users.create({ ...input, name: 'Ada', email: 'ada@example.com' });
    const grace = await users.create({ ...input, name: 'Grace', email: 'grace@example.com' });
    if (ada === 'duplicate' || grace === 'duplicate') throw new Error('duplicate');
    const { id, at, sid } = await addEvent(pool, {
      ...{ action: 'app.update', actor_id: ada.id, user_id: grace.id, client_id: NOTES },
      ...{ app_name: 'Notes', sid: randomUUID(), ip: '::1', details: { changes: {} } },
    });
    const bare = await addEvent(pool, { actor_id: ADA, outcome: 'failed', reason: 'busy' });
    expect((await reader.page({}, 50)).rows).toEqual([
      {
        ...{ id: bare.id, at: bare.at, action: 'login.succeeded' },
        ...{ outcome: 'failed', reason: 'busy', actorId: ADA },
      },
      {
        ...{ id, at, action: 'app.update', outcome: 'ok', clientId: NOTES, appName: 'Notes' },
        ...{ actorId: ada.id, actorName: 'Ada', actorEmail: 'ada@example.com' },
        ...{ userId: grace.id, userName: 'Grace', userEmail: 'grace@example.com' },
        ...{ sid, ip: '::1', details: { changes: {} } },
      },
    ]);
  });
});

describe('the newest event', () => {
  it('is the one of the search, or none', async () => {
    expect(await reader.newest({})).toBeUndefined();
    const first = await add({ action: 'logout' });
    const second = await add();
    expect(await reader.newest({})).toBe(second);
    expect(await reader.newest({ action: 'logout' })).toBe(first);
    expect(await reader.newest({ action: 'keys.rotated' })).toBeUndefined();
  });
});

describe('the oldest event', () => {
  it('is the one of the search, or none', async () => {
    expect(await reader.oldest({})).toBeUndefined();
    const first = await add({ actor_id: ADA });
    const second = await add({ action: 'logout', user_id: ADA });
    await add({ user_id: GRACE });
    expect(await reader.oldest({})).toBe(first);
    expect(await reader.oldest({ user: ADA })).toBe(first);
    expect(await reader.oldest({ ownOf: ADA })).toBe(second);
    expect(await reader.oldest({ action: 'logout' })).toBe(second);
    expect(await reader.oldest({ action: 'keys.rotated' })).toBeUndefined();
  });

  // The pruning goes by the time.
  it('is the earliest one when the search has only days', async () => {
    await add({ at: new Date('2027-01-01T23:59:59Z') });
    await add({ at: new Date('2027-01-02T12:00:00Z') });
    const earliest = await add({ at: new Date('2027-01-02T00:00:00Z') });
    await add({ at: new Date('2027-01-03T00:00:00Z') });
    const from = new Date('2027-01-02');
    expect(await reader.oldest({ from })).toBe(earliest);
    expect(await reader.oldest({ from, until: new Date('2027-01-03') })).toBe(earliest);
    expect(await reader.oldest({ from: new Date('2027-01-04') })).toBeUndefined();
  });

  it.each([
    ['an app', { client_id: NOTES }, { app: NOTES }],
    ['an action', { action: 'logout' }, { action: 'logout' }],
  ] as const)('is the earliest one of %s from a day on', async (_, fields, filter) => {
    await add({ ...fields, at: new Date('2027-01-02T12:00:00Z') });
    const earliest = await add({ ...fields, at: new Date('2027-01-02T00:00:00Z') });
    await add({ at: new Date('2027-01-02T00:00:00Z') }); // of something else
    const before = await add({ ...fields, at: new Date('2027-01-01T23:59:59Z') });
    const from = new Date('2027-01-02');
    expect(await reader.oldest({ ...filter, from })).toBe(earliest);
    expect(await reader.oldest({ ...filter, from, until: new Date('2027-01-03') })).toBe(earliest);
    expect(await reader.oldest({ ...filter, from: new Date('2027-01-03') })).toBeUndefined();
    expect(await reader.oldest(filter)).toBe(before);
  });

  // The clock of Postgres can be set back.
  it.each([
    ['a user who did it', { actor_id: ADA }, { user: ADA }],
    ['a user it was done to', { user_id: ADA }, { user: ADA }],
    ['one’s own', { user_id: ADA }, { ownOf: ADA }],
    ['an app', { client_id: NOTES }, { app: NOTES }],
    ['an action', { action: 'logout' }, { action: 'logout' }],
  ] as const)('is the earliest one, and not the one with the lowest id: %s', async (...all) => {
    const [, fields, search] = all;
    await add({ at: new Date('2026-12-31') }); // of something else
    await add({ ...fields, at: new Date('2027-01-02') });
    const earliest = await add({ ...fields, at: new Date('2027-01-01') });
    await add({ ...fields, at: new Date('2027-01-03') });
    expect(await reader.oldest(search)).toBe(earliest);
  });

  it('is there, or not any more', async () => {
    const id = await add();
    expect(await reader.has(id)).toBe(true);
    expect(await reader.has(String(BigInt(id) + 1n))).toBe(false);
  });
});
