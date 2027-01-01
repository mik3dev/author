import type { Pool } from 'pg';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { untilBlockedBy } from '../../test/locks.js';
import { setPassword } from '../../test/passwords.js';
import { usePgTestDb } from '../../test/test-db.js';
import { inTransaction } from '../db/pool.js';
import { sha256Hex } from '../opaque.js';
import { parseEmail, type User, UsersRepository, type WithChange } from './users.repository.js';

const db = usePgTestDb();

let pool: Pool;
let users: UsersRepository;
beforeAll(async () => {
  pool = await db.freshPool();
  users = new UsersRepository(pool);
});
beforeEach(async () => {
  await pool.query('DELETE FROM users');
});

const input = (email: string, isAdmin = false) => ({
  email,
  name: 'Ada',
  passwordHash: 'hash',
  isAdmin,
  mustChangePassword: false,
});

async function add(email: string, isAdmin = false): Promise<User> {
  const user = await users.create(input(email, isAdmin));
  if (user === 'duplicate') throw new Error('duplicate');
  return user;
}

const twoAdmins = async (): Promise<[User, User]> => [
  await add('a@example.com', true),
  await add('b@example.com', true),
];

const activeAdmins = async (): Promise<number> =>
  (await users.list()).filter(user => user.isAdmin && !user.disabled).length;

describe('UsersRepository', () => {
  it('finds a user whatever the case and spaces of the email', async () => {
    const created = await add(' Ada@Example.com ');
    expect(created.email).toBe('ada@example.com');
    expect(await users.findByEmail('ada@example.com')).toEqual(created);
    expect(await users.findByEmail('  ADA@EXAMPLE.COM ')).toEqual(created);
    expect(await users.findById(created.id)).toEqual(created);
  });

  it('returns every field of a new user', async () => {
    const user = await add('ada@example.com');
    expect(user).toEqual({
      id: expect.stringMatching(/^[0-9a-f-]{36}$/),
      email: 'ada@example.com',
      name: 'Ada',
      passwordHash: 'hash',
      isAdmin: false,
      isAuditor: false,
      disabled: false,
      mustChangePassword: false,
      temporaryUntil: null,
      createdAt: expect.any(Date),
    });
  });

  it('gives a temporary password 7 days, and the own one no limit', async () => {
    vi.useFakeTimers({ toFake: ['Date'], now: 1000 });
    try {
      const until = 1000 + 7 * 24 * 3_600_000;
      const user = await users.create({ ...input('ada@example.com'), mustChangePassword: true });
      expect(user).toMatchObject({ temporaryUntil: until });
      const { id } = user as User;
      await users.replaceTemporaryPassword(id, sha256Hex('hash'), 'own');
      expect(await users.findById(id)).toMatchObject({ temporaryUntil: null });
      vi.setSystemTime(2000);
      const reset = await users.resetPassword(id, 'own', 'second temporary');
      expect(reset).toMatchObject({ mustChangePassword: true, temporaryUntil: until + 1000 });
      expect(await users.findById(id)).toEqual(reset);
    } finally {
      vi.useRealTimers();
    }
  });

  it('refuses a second user with the same normalized email', async () => {
    await add('ada@example.com');
    expect(await users.create(input(' ADA@example.com'))).toBe('duplicate');
  });

  it('finds nothing for an unknown or malformed email or id', async () => {
    expect(await users.findByEmail('nobody@example.com')).toBeUndefined();
    expect(await users.findByEmail('not-an-email')).toBeUndefined();
    expect(await users.findByEmail('ada\u0000@example.com')).toBeUndefined(); // Postgres refuses NUL
    expect(await users.findById('00000000-0000-0000-0000-000000000000')).toBeUndefined();
    expect(await users.findById('nope')).toBeUndefined();
  });

  it('upgrades a hash only while it is the one that was verified, and says so', async () => {
    const { id } = await add('ada@example.com');
    await setPassword(pool, id, 'old', true);
    expect(await users.upgradeHash(id, 'old', 'upgraded')).toBe(true);
    expect(await users.upgradeHash(id, 'old', 'upgraded again')).toBe(false);
    expect(await users.findById(id)).toMatchObject({
      passwordHash: 'upgraded',
      mustChangePassword: true,
    });
  });

  it('replaces only the temporary password that opened the session', async () => {
    const { id } = await add('ada@example.com');
    const replace = (temporary: string) =>
      users.replaceTemporaryPassword(id, sha256Hex(temporary), 'own');
    expect(await replace('hash')).toBe(false); // not temporary
    await setPassword(pool, id, 'second temporáry', true);
    expect(await replace('first temporary')).toBe(false);
    expect(await users.findById(id)).toMatchObject({ passwordHash: 'second temporáry' });
    expect(await replace('second temporáry')).toBe(true);
    expect(await users.findById(id)).toMatchObject({
      passwordHash: 'own',
      mustChangePassword: false,
    });
  });

  it('replaces a temporary password together with what goes with it, or not at all', async () => {
    const { id } = await add('ada@example.com');
    await setPassword(pool, id, 'temporary', true);
    const replace = (temporary: string, also: WithChange) =>
      users.replaceTemporaryPassword(id, sha256Hex(temporary), 'own', also);
    const gone = new Error('database gone');
    await expect(replace('temporary', () => Promise.reject(gone))).rejects.toBe(gone);
    const kept = { passwordHash: 'temporary', mustChangePassword: true };
    expect(await users.findById(id)).toMatchObject(kept);
    const also = vi.fn(async () => {});
    expect(await replace('another', also)).toBe(false);
    expect(also).not.toHaveBeenCalled();
    expect(await replace('temporary', also)).toBe(true);
    expect(also).toHaveBeenCalledOnce();
  });

  it('knows whether there is an admin', async () => {
    await add('a@example.com');
    expect(await users.hasAdmin()).toBe(false);
    await add('b@example.com', true);
    expect(await users.hasAdmin()).toBe(true);
  });

  it('creates the first admin only while there is none, also when two requests race', async () => {
    const first = (email: string) =>
      users.createFirstAdmin({ email, name: 'Ada', passwordHash: 'hash' });
    const results = await Promise.all([first('a@example.com'), first('b@example.com')]);
    expect(results.filter(result => result === 'exists')).toHaveLength(1);
    expect(await users.list()).toMatchObject([{ isAdmin: true, mustChangePassword: false }]);
    expect(await first('c@example.com')).toBe('exists');
  });

  it('takes only the email for a duplicate, and not what else goes wrong with it', async () => {
    const first = users.createFirstAdmin(
      { email: 'ada@example.com', name: 'Ada', passwordHash: 'hash' },
      async client => {
        await client.query(`INSERT INTO sealed_secrets VALUES ('same', 'a'), ('same', 'b')`);
      },
    );
    await expect(first).rejects.toMatchObject({
      code: '23505',
      constraint: 'sealed_secrets_pkey',
    });
    expect(await users.list()).toEqual([]);
  });

  it('creates a user together with what goes with it, or not at all', async () => {
    const gone = new Error('database gone');
    const email = 'ada@example.com';
    await expect(users.create(input(email), () => Promise.reject(gone))).rejects.toBe(gone);
    expect(await users.list()).toEqual([]);
    const also = vi.fn(async () => {});
    const user = await users.create(input(email), also);
    expect(also.mock.calls).toEqual([[expect.anything(), user]]);
    expect(await users.create(input(email), also)).toBe('duplicate');
    expect(also).toHaveBeenCalledOnce();
  });

  it('changes an administrator together with what goes with it, or not at all', async () => {
    const { id } = await add('a@example.com', true);
    const also = vi.fn(async () => {});
    expect(await users.setAdmin(id, false, also)).toBe('last-admin');
    expect(also).not.toHaveBeenCalled();
    await add('b@example.com', true);
    const gone = new Error('database gone');
    await expect(users.setAdmin(id, false, () => Promise.reject(gone))).rejects.toBe(gone);
    expect(await users.findById(id)).toMatchObject({ isAdmin: true });
    expect(await users.setAdmin(id, false, also)).toBe('ok');
    expect(also).toHaveBeenCalledOnce();
  });

  it('says whether a flag had the value already, as the change before it left it', async () => {
    const { id } = await add('a@example.com');
    const also = vi.fn(async () => {});
    await users.setAuditor(id, true, also);
    await users.setAuditor(id, true, also);
    let revoked: Promise<void> | undefined;
    await inTransaction(pool, async client => {
      await client.query('UPDATE users SET is_auditor = false WHERE id = $1', [id]);
      revoked = users.setAuditor(id, false, also);
      await untilBlockedBy(pool, client);
    });
    await revoked;
    const client = expect.anything();
    expect(also.mock.calls).toEqual([
      [client, false],
      [client, true],
      [client, true],
    ]);
  });

  it('refuses to disable or demote the last active admin, also when two requests race', async () => {
    for (let round = 0; round < 5; round++) {
      await pool.query('DELETE FROM users');
      const [a, b] = await twoAdmins();
      const r = await Promise.all([users.setDisabled(a.id, true), users.setAdmin(b.id, false)]);
      expect(r.sort()).toEqual(['last-admin', 'ok']);
      expect(await activeAdmins()).toBe(1);
    }
  });

  it('keeps the only active admin, and accepts changes that change nothing', async () => {
    const [a, b] = await twoAdmins();
    expect(await users.setDisabled(a.id, true)).toBe('ok');
    expect(await users.setDisabled(a.id, true)).toBe('ok');
    expect(await users.setAdmin(a.id, false)).toBe('ok'); // disabled: not an active admin
    expect(await users.setDisabled(b.id, true)).toBe('last-admin');
    expect(await users.setAdmin(b.id, false)).toBe('last-admin');
    expect(await users.setAdmin(b.id, true)).toBe('ok');
    expect(await users.setDisabled(a.id, false)).toBe('ok');
    expect(await users.setDisabled('nope', true)).toBe('ok');
    expect(await activeAdmins()).toBe(1);
  });

  it('does not count an admin whose temporary password has expired', async () => {
    const [a, b] = await twoAdmins();
    const temporary = (until: number) =>
      pool.query(
        'UPDATE users SET must_change_password = true, temporary_until = $2 WHERE id = $1',
        [b.id, until],
      );
    await temporary(Date.now() - 1);
    expect(await users.setDisabled(a.id, true)).toBe('last-admin');
    expect(await users.setAdmin(a.id, false)).toBe('last-admin');
    expect(await users.setAdmin(b.id, false)).toBe('ok');
    expect(await users.setAdmin(b.id, true)).toBe('ok');
    await temporary(Date.now() + 60_000);
    expect(await users.setDisabled(a.id, true)).toBe('ok');
  });
});

describe('user fields', () => {
  it.each([
    [' Ada@Example.COM ', 'ada@example.com'],
    ['jose\u0301@example.com', 'jos\u00e9@example.com'],
    ['no-at.example.com', undefined],
    ['two@@example.com', undefined],
    ['@example.com', undefined],
    ['ada@', undefined],
    ['a da@example.com', undefined],
    ['ada\u0000@example.com', undefined],
    [`${'a'.repeat(243)}@example.com`, undefined],
    [undefined, undefined],
  ])('email %j: %j', (value, expected) => {
    expect(parseEmail(value)).toBe(expected);
  });
});
