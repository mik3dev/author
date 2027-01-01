import { once } from 'node:events';
import { type AddressInfo, connect } from 'node:net';
import { setTimeout } from 'node:timers/promises';
import { keyStoreResolver, verifyJwt } from '@mik3dev/auth-crypto';
import { generateKek } from '@mik3dev/auth-envelope';
import { AuthenticationService } from '@mik3dev/nestjs-auth';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { NestApplication, NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Pool } from 'pg';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { untilBlockedBy } from '../test/locks.js';
import { testConfig } from '../test/test-config.js';
import { usePgTestDb } from '../test/test-db.js';
import type { ServerConfig } from './config.js';
import { createApp } from './create-app.js';
import { PG_POOL } from './db/pool.js';
import { DbKeyStore } from './keys/db-key-store.js';

const db = usePgTestDb();

describe('createApp', () => {
  let app: NestExpressApplication;
  beforeAll(async () => {
    app = await createApp(testConfig(await db.freshUrl()), { logger: false });
  });
  afterAll(() => app.close());

  it('answers /healthz and hides x-powered-by', async () => {
    const res = await request(app.getHttpServer()).get('/healthz').expect(200, { ok: true });
    expect(res.headers['x-powered-by']).toBeUndefined();
  });

  it('refuses a form over 10 KB without echoing it', async () => {
    const res = await request(app.getHttpServer())
      .post('/healthz')
      .type('form')
      .send(`pad=${'secret'.repeat(2000)}`);
    expect(res.status).toBe(413);
    expect(res.body).toEqual({ message: 'invalid request' });
  });

  it('answers any body-parser error with the same constant body', async () => {
    const res = await request(app.getHttpServer())
      .post('/healthz')
      .type('form')
      .set('content-encoding', 'br-x')
      .send('a=1');
    expect(res.status).toBe(415);
    expect(res.body).toEqual({ message: 'invalid request' });
  });

  it('refuses more than 1000 form fields with the constant body', async () => {
    const res = await request(app.getHttpServer())
      .post('/healthz')
      .type('form')
      .send(Array(1001).fill('a=1').join('&'));
    expect(res.status).toBe(413);
    expect(res.body).toEqual({ message: 'invalid request' });
  });

  it('lets a body under the limit through to routing', async () => {
    await request(app.getHttpServer())
      .post('/healthz')
      .type('form')
      .send(`pad=${'x'.repeat(9000)}`)
      .expect(404);
  });

  it('trusts the configured number of proxy hops', () => {
    expect(app.getHttpAdapter().getInstance().get('trust proxy')).toBe(1);
  });
});

describe('createApp and the library modules', () => {
  const boot = (config: ServerConfig) => createApp(config, { logger: false });
  const jwks = async (app: NestExpressApplication): Promise<Record<string, unknown>[]> =>
    (await request(app.getHttpServer()).get('/.well-known/jwks.json').expect(200)).body.keys;

  it('publishes the public half of both key lines', async () => {
    const app = await boot(testConfig(await db.freshUrl()));
    const keys = await jwks(app);
    await app.close();
    expect(keys.map(key => key.alg)).toEqual(['Ed25519', 'Ed25519', 'RS256', 'RS256']);
    for (const key of keys) {
      expect(Object.keys(key).filter(member => /^(d|p|q|dp|dq|qi|k|priv)$/.test(member))).toEqual(
        [],
      );
    }
  });

  it('signs sessions with the access line, for the issuer as audience', async () => {
    const config = testConfig(await db.freshUrl());
    const app = await boot(config);
    const { accessToken, expiresIn } = await app
      .get(AuthenticationService)
      .issueSession('user-1', { amr: ['pwd'] });
    const claims = await verifyJwt(accessToken, keyStoreResolver(app.get(DbKeyStore).keyStore), {
      issuer: config.issuer,
      audience: config.issuer,
      algorithms: ['Ed25519'],
      typ: { values: ['at+jwt'] },
    });
    await app.close();
    expect(claims.sub).toBe('user-1');
    expect(expiresIn).toBe(config.ttl.accessSec);
  });

  it('stores the refresh tokens of the library, with the configured lifetimes', async () => {
    const base = testConfig(await db.freshUrl());
    const app = await boot({
      ...base,
      ttl: { ...base.ttl, refreshSec: 3333, refreshMaxSec: 44444 },
    });
    const before = Date.now();
    await app.get(AuthenticationService).issueSession('user-1', { amr: ['pwd'] });
    const { rows } = await app.get<Pool>(PG_POOL).query('SELECT * FROM refresh_tokens');
    await app.close();
    expect(rows).toHaveLength(1);
    expect(Math.floor((rows[0].expires_at - before) / 60_000)).toBe(55); // 3333 s
    expect(Math.floor((rows[0].family_expires_at - before) / 60_000)).toBe(740); // 44444 s
  });

  it('keeps retired keys for the token lifetime of their line plus 5 minutes', async () => {
    const config = testConfig(await db.freshUrl());
    const open = vi.spyOn(DbKeyStore, 'open');
    await (await boot(config)).close();
    expect(open.mock.calls[0]?.[2].retireAfterMs).toEqual({ access: 600_000, id: 43_500_000 });
    open.mockRestore();
  });

  it('keeps the keys and the password pepper across a restart', async () => {
    const config = testConfig(await db.freshUrl());
    const first = await boot(config);
    const keys = await jwks(first);
    const hash = await first.get(PasswordService).hash('correct horse battery');
    await first.close();
    expect(hash).toMatch(/^\$argon2id\$/);

    const second = await boot(config);
    expect(await jwks(second)).toEqual(keys);
    expect(await second.get(PasswordService).verify(hash, 'correct horse battery')).toBe(true);
    await second.close();
  });

  it('peppers and hashes with the configured cost, and applies the default policy', async () => {
    const app = await boot(testConfig(await db.freshUrl()));
    const passwords = app.get(PasswordService);
    const hash = await passwords.hash('correct horse battery');
    const problems = await passwords.check('short');
    await app.close();
    expect(hash).toMatch(/,t=3,p=1,pv=p1\$/);
    expect(problems.ok).toBe(false);
  });

  it.each([true, false])('looks passwords up in HIBP only when enabled (%s)', async hibp => {
    const fetch = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(''));
    const app = await boot({ ...testConfig(await db.freshUrl()), hibp });
    await app.get(PasswordService).check('correct horse battery');
    await app.close();
    expect(fetch).toHaveBeenCalledTimes(hibp ? 1 : 0);
    fetch.mockRestore();
  });

  it('refuses to start with a KEK that does not open the stored keys', async () => {
    const config = testConfig(await db.freshUrl());
    await (await boot(config)).close();
    await expect(boot({ ...config, kek: generateKek('aes-kw').key })).rejects.toThrow(
      'the KEK does not open the keys stored in the database',
    );
  });
});

describe('closing the app', () => {
  it('lets a request under way end, and does not wait for a connection that says nothing', async () => {
    const url = await db.freshUrl();
    const app = await createApp(testConfig(url), { logger: false });
    await app.listen(0, '127.0.0.1');
    const { port } = app.getHttpServer().address() as AddressInfo;
    const other = new Pool({ connectionString: url });
    const holder = await other.connect();
    const silent = connect(port, '127.0.0.1');
    const halfway = connect(port, '127.0.0.1');
    try {
      await Promise.all([once(silent, 'connect'), once(halfway, 'connect')]);
      halfway.write('GET /healthz HTTP/1.1\r\n');
      const cut = Promise.all([once(silent, 'close'), once(halfway, 'close')]);

      await holder.query('BEGIN; LOCK TABLE users');
      const answer = fetch(`http://127.0.0.1:${port}/login`, { redirect: 'manual' });
      await untilBlockedBy(other, holder);
      const start = Date.now();
      const closed = app.close();
      await setTimeout(1000);
      await holder.query('COMMIT');

      expect((await answer).headers.get('location')).toBe('/setup');
      expect(silent.destroyed).toBe(false);
      await Promise.all([closed, cut]);
      expect(Date.now() - start).toBeLessThan(9000); // Docker kills it after 10 seconds, unless it is told otherwise
    } finally {
      silent.destroy();
      halfway.destroy();
      holder.release(true);
      await other.end();
    }
  });

  it('is immediate when nothing is open', async () => {
    const app = await createApp(testConfig(await db.freshUrl()), { logger: false });
    await app.listen(0, '127.0.0.1');
    const { port } = app.getHttpServer().address() as AddressInfo;
    await (await fetch(`http://127.0.0.1:${port}/healthz`)).text(); // leaves its connection idle
    const start = Date.now();
    await app.close();
    expect(Date.now() - start).toBeLessThan(4000);
  });
});

describe('createApp and the Postgres pool', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const boot = async () => createApp(testConfig(await db.freshUrl()), { logger: false });

  it('migrates the database and ends the pool on close', async () => {
    const app = await boot();
    const pool = app.get<Pool>(PG_POOL);
    const { rows } = await pool.query('SELECT version FROM schema_migrations');
    expect(rows).toEqual([{ version: 1 }, { version: 2 }, { version: 3 }]);
    await app.close();
    expect(pool.ended).toBe(true);
  });

  it.each([
    ['the migration', () => vi.spyOn(Pool.prototype, 'connect')],
    ['building the app', () => vi.spyOn(NestFactory, 'create')],
    ['initializing the app', () => vi.spyOn(NestApplication.prototype, 'init')],
  ])('ends the pool when %s fails', async (_stage, spy) => {
    const url = await db.freshUrl();
    const end = vi.spyOn(Pool.prototype, 'end');
    spy().mockRejectedValueOnce(new Error('boot failure') as never);
    await expect(createApp(testConfig(url), { logger: false })).rejects.toThrow('boot failure');
    // Once, by the app: the helpers ended their own pools before the spy was installed.
    expect(end).toHaveBeenCalledTimes(1);
  });
});
