import { randomUUID } from 'node:crypto';
import { Logger } from '@nestjs/common';
import type { Pool } from 'pg';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { ACTOR, appInput, CALLBACK, CHALLENGE } from '../../test/apps.js';
import { testConfig } from '../../test/test-config.js';
import { usePgTestDb } from '../../test/test-db.js';
import { AppsRepository } from '../apps/apps.repository.js';
import { AppsService } from '../apps/apps.service.js';
import { AuditLog } from '../audit/audit-log.js';
import { newOpaque, sha256Hex } from '../opaque.js';
import { UsersRepository } from '../users/users.repository.js';
import { type CodeGrant, CodeStore } from './code-store.js';
import { PgRefreshTokenStore } from './pg-refresh-token.store.js';

const db = usePgTestDb();
Logger.overrideLogger(false); // each change of an app logs a line
const SECOND = 1000;

let pool: Pool;
let apps: AppsService;
let codes: CodeStore;
let grant: CodeGrant;
beforeAll(async () => {
  pool = await db.freshPool();
  apps = new AppsService(
    pool,
    new AppsRepository(pool),
    new PgRefreshTokenStore(pool, new AuditLog(pool)),
  );
  codes = new CodeStore(pool, testConfig('postgres://unused'));
  const user = await new UsersRepository(pool).create({
    email: 'ada@example.com',
    name: 'Ada',
    passwordHash: 'hash',
    isAdmin: false,
    mustChangePassword: false,
  });
  grant = {
    clientId: (await apps.create(appInput(), ACTOR)).app.clientId,
    redirectUri: CALLBACK,
    codeChallenge: CHALLENGE,
    nonce: 'n',
    scope: ['openid', 'notes:read'],
    audience: 'https://api.example',
    userId: user === 'duplicate' ? expect.unreachable() : user.id,
    sid: randomUUID(),
    authTimeMs: 1234.5,
    amr: ['pwd'],
  };
});
afterEach(() => {
  vi.useRealTimers();
});

/** Moves the clock; Postgres and its driver keep the real timers. */
const later = (ms: number) => vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + ms });
const tokens = () => ({ familyId: randomUUID(), jti: randomUUID(), accessExpiresAt: 99.5 });

describe('CodeStore', () => {
  it('stores only the hash of the code', async () => {
    const code = await codes.create(grant);
    expect(code).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const { rows } = await pool.query('SELECT * FROM authorization_codes WHERE code_hash = $1', [
      sha256Hex(code),
    ]);
    expect(rows).toHaveLength(1);
    expect(JSON.stringify(rows)).not.toContain(code);
  });

  it('finds the grant of a code, also of a used or expired one', async () => {
    const code = await codes.create(grant);
    expect(await codes.find(code)).toStrictEqual(grant);
    await codes.consume(code);
    expect(await codes.find(code)).toStrictEqual(grant);
    later(61 * SECOND);
    expect(await codes.find(code)).toStrictEqual(grant);
    for (const other of [newOpaque(), '', '\u0000', sha256Hex(code)]) {
      expect(await codes.find(other)).toBeUndefined();
    }
  });

  it('leaves out a nonce that was not sent', async () => {
    const rest: CodeGrant = { ...grant, audience: null };
    delete rest.nonce;
    expect(await codes.find(await codes.create(rest))).toStrictEqual(rest);
  });

  it('is good for 60 seconds', async () => {
    const [one, two] = [await codes.create(grant), await codes.create(grant)];
    later(59 * SECOND);
    expect(await codes.consume(one)).toBe('ok');
    later(SECOND);
    expect(await codes.consume(two)).toBe('expired');
    expect(await codes.consume(two)).toBe('expired'); // never used: not a replay
  });

  it('answers "expired" for an unknown code', async () => {
    expect(await codes.consume(newOpaque())).toBe('expired');
    expect(await codes.consume('\u0000')).toBe('expired');
  });

  it('hands a code to exactly one of 20 concurrent consumers', async () => {
    const code = await codes.create(grant);
    const results = await Promise.all(Array.from({ length: 20 }, () => codes.consume(code)));
    expect(results.filter(result => result === 'ok')).toHaveLength(1);
    expect(results.filter(result => result !== 'ok')).toEqual(Array(19).fill({ replayed: {} }));
  });

  it('returns what a replayed code produced, also after its 60 seconds', async () => {
    const code = await codes.create(grant);
    expect(await codes.consume(code)).toBe('ok');
    const linked = tokens();
    expect(await codes.linkTokens(code, linked)).toBe('ok');
    expect(await codes.consume(code)).toEqual({ replayed: linked });
    later(3600 * SECOND);
    expect(await codes.consume(code)).toEqual({ replayed: linked });
  });

  it('links tokens without a refresh family', async () => {
    const code = await codes.create(grant);
    await codes.consume(code);
    const linked = { jti: randomUUID(), accessExpiresAt: 99.5 };
    await codes.linkTokens(code, linked);
    expect(await codes.consume(code)).toStrictEqual({ replayed: linked });
  });

  it('reports a replay that arrived before the tokens were linked', async () => {
    const code = await codes.create(grant);
    expect(await codes.consume(code)).toBe('ok');
    expect(await codes.consume(code)).toEqual({ replayed: {} });
    expect(await codes.linkTokens(code, tokens())).toBe('replayed');
  });

  it('tells a code that is gone, because its app was deleted, from a replay', async () => {
    const { app } = await apps.create(appInput(), ACTOR);
    const code = await codes.create({ ...grant, clientId: app.clientId });
    await codes.consume(code);
    await apps.delete(app.clientId, ACTOR);
    expect(await codes.linkTokens(code, tokens())).toBe('gone');
  });
});
