import { randomUUID } from 'node:crypto';
import type { Pool, PoolClient } from 'pg';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { eventsIn } from '../../test/audit.js';
import { startServer } from '../../test/harness.js';
import { captureLogs } from '../../test/logs.js';
import { failNextCommit } from '../../test/lost-commit.js';
import { usePgTestDb } from '../../test/test-db.js';
import { afterCommit, inTransaction } from '../db/pool.js';
import type { AuditEvent } from './audit-event.js';
import { logStored, recordEvent } from './record.js';

const db = usePgTestDb();
const ENABLE = { action: 'user.enable', actorId: randomUUID(), userId: randomUUID() } as const;

let pool: Pool;
let log: ReturnType<typeof captureLogs>;
beforeEach(async () => {
  log = captureLogs();
  pool = await db.freshPool();
});
afterEach(async () => {
  vi.restoreAllMocks();
  await pool.end();
});

const record = (event: AuditEvent): Promise<void> =>
  inTransaction(pool, client => recordEvent(client, event));

describe('recordEvent', () => {
  it('writes the event, and logs its line after the commit', async () => {
    const sid = randomUUID();
    await inTransaction(pool, async client => {
      await recordEvent(client, { ...ENABLE, sid, details: { some: ['thing'] } });
      expect(log.lines()).toEqual([]);
    });
    const [row, ...others] = await eventsIn(pool);
    expect(others).toEqual([]);
    expect(row).toEqual({
      id: expect.stringMatching(/^\d+$/),
      at: expect.any(Date),
      action: 'user.enable',
      outcome: 'ok',
      reason: null,
      actor_id: ENABLE.actorId,
      user_id: ENABLE.userId,
      client_id: null,
      app_name: null,
      sid,
      ip: null, // outside of a request
      details: { some: ['thing'] },
    });
    expect(log.raw()).toEqual([
      {
        event: 'admin.action',
        action: 'user.enable',
        userId: ENABLE.userId,
        adminId: ENABLE.actorId,
        at: row!.at.toISOString(),
        auditId: row!.id,
      },
    ]);
  });

  it('writes an event with a reason as failed', async () => {
    await record({ action: 'login.failed', reason: 'disabled', userId: ENABLE.userId });
    expect(await eventsIn(pool)).toMatchObject([{ outcome: 'failed', reason: 'disabled' }]);
  });

  it.each<[string, (client: PoolClient) => Promise<unknown>]>([
    ['the work after it fails', () => Promise.reject(new Error('undone'))],
    ['the event cannot be written', client => recordEvent(client, { ...ENABLE, userId: 'nope' })],
  ])('logs nothing, and leaves no row, when %s', async (_, then) => {
    const undone = inTransaction(pool, async client => {
      await recordEvent(client, ENABLE);
      await then(client);
    });
    await expect(undone).rejects.toThrow();
    expect(await eventsIn(pool)).toEqual([]);
    // The next transaction has the same connection, or one in its place, and only its own line.
    await record({ ...ENABLE, action: 'user.disable' });
    expect(log.events().map(({ action }) => action)).toEqual(['user.disable']);
  });

  it('logs nothing when the commit fails', async () => {
    failNextCommit(pool);
    await expect(record(ENABLE)).rejects.toThrow('COMMIT was not received');
    expect(log.lines()).toEqual([]);
    expect(await eventsIn(pool)).toEqual([]);
  });

  // Postgres answers such a COMMIT with a ROLLBACK, and no error.
  it('logs nothing when a query failed and nobody said so', async () => {
    await inTransaction(pool, async client => {
      await recordEvent(client, ENABLE);
      await client.query('SELECT 1 / 0').catch(() => undefined);
    });
    expect(log.lines()).toEqual([]);
    expect(await eventsIn(pool)).toEqual([]);
  });

  it('refuses a client that is in no transaction of inTransaction', async () => {
    const client = await pool.connect();
    try {
      await expect(recordEvent(client, ENABLE)).rejects.toThrow('inTransaction');
    } finally {
      client.release(); // or `pool.end()` would wait for it
    }
    let late: PoolClient | undefined;
    await inTransaction(pool, async used => {
      late = used;
    });
    expect(() => afterCommit(late!, () => undefined)).toThrow('inTransaction');
    expect(await eventsIn(pool)).toEqual([]);
  });

  it('takes the name of the app from the table, or the one it is given', async () => {
    await pool.query(`INSERT INTO apps (client_id, name, type) VALUES ('one', 'One', 'public')`);
    await record({ action: 'app.update', clientId: 'one' });
    await record({ action: 'app.delete', clientId: 'gone', appName: 'Gone' });
    await record({ action: 'app.delete', clientId: 'unknown' });
    expect((await eventsIn(pool)).map(row => [row.client_id, row.app_name])).toEqual([
      ['one', 'One'],
      ['gone', 'Gone'],
      ['unknown', null],
    ]);
  });
});

describe('the address of an event', () => {
  it('is that of the request, through awaits and queries', async () => {
    const server = await startServer();
    onTestFinished(() => server.close());
    log = captureLogs(); // the harness ends the one of before
    await request(server.address)
      .post('/setup')
      .set('origin', server.url)
      .set('x-forwarded-for', '10.9.8.7')
      .type('form')
      .send({
        code: server.setupCode,
        name: 'Ada',
        email: 'ada@example.com',
        password: 'correct horse battery',
      })
      .expect(303);
    expect(await eventsIn(server.pool)).toMatchObject([
      { action: 'setup.completed', ip: '10.9.8.7' },
    ]);
    expect(log.raw()).toMatchObject([{ event: 'setup.completed', ip: '10.9.8.7' }]);
  });
});

describe('the line of an event', () => {
  const at = new Date('2027-01-01T15:04:11.123Z');
  const ids = { actorId: 'actor', userId: 'user', clientId: 'client', sid: 'sid' };
  const names = { userId: 'user', clientId: 'client' };
  const details = { accessKid: 'a', idKid: 'i', changes: { name: 'secret' } };

  it.each<[AuditEvent, Record<string, unknown>]>([
    [
      { action: 'app.update', ...ids, details },
      { event: 'admin.action', action: 'app.update', ...names, adminId: 'actor' },
    ],
    [
      { action: 'app.sign-in', ...ids, details },
      { event: 'app.sign-in', ...names },
    ],
    [
      { action: 'keys.rotated', actorId: 'actor', details },
      { event: 'keys.rotated', adminId: 'actor', accessKid: 'a', idKid: 'i' },
    ],
    [
      { action: 'login.failed', reason: 'disabled', userId: 'user', details },
      { event: 'login.failed', reason: 'disabled', userId: 'user' },
    ],
  ])('has its name and fields, and no other details: %o', (event, line) => {
    logStored({ ...event, id: '7', at, ip: '10.0.0.8' }, { limit: 'account' });
    expect(log.raw()).toEqual([
      { ...line, limit: 'account', at: '2027-01-01T15:04:11.123Z', ip: '10.0.0.8', auditId: '7' },
    ]);
  });
});
