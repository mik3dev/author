import { NestApplication, NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Pool } from 'pg';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { testConfig } from '../test/test-config.js';
import { usePgTestDb } from '../test/test-db.js';
import { createApp } from './create-app.js';
import { PG_POOL } from './db/pool.js';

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

  it.each([
    ['application/json', JSON.stringify({ pad: 'secret'.repeat(2000) })],
    ['application/x-www-form-urlencoded', `pad=${'secret'.repeat(2000)}`],
  ])('refuses a body over 10 KB without echoing it (%s)', async (type, body) => {
    const res = await request(app.getHttpServer())
      .post('/healthz')
      .set('content-type', type)
      .send(body);
    expect(res.status).toBe(413);
    expect(res.body).toEqual({ message: 'invalid request' });
  });

  it('answers any body-parser error with the same constant body', async () => {
    const res = await request(app.getHttpServer())
      .post('/healthz')
      .set('content-type', 'application/json')
      .set('content-encoding', 'br-x')
      .send('{}');
    expect(res.status).toBe(415);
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

describe('createApp and the Postgres pool', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const boot = async () => createApp(testConfig(await db.freshUrl()), { logger: false });

  it('migrates the database and ends the pool on close', async () => {
    const app = await boot();
    const pool = app.get<Pool>(PG_POOL);
    const { rows } = await pool.query('SELECT version FROM schema_migrations');
    expect(rows).toEqual([{ version: 1 }]);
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
