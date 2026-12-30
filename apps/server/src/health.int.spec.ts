import { once } from 'node:events';
import { type AddressInfo, connect, createServer, type Server, type Socket } from 'node:net';
import { Logger } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import type { Pool } from 'pg';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { testConfig } from '../test/test-config.js';
import { usePgTestDb } from '../test/test-db.js';
import { createApp } from './create-app.js';
import { PG_POOL } from './db/pool.js';

const db = usePgTestDb();

/** A TCP relay to Postgres that can go silent or drop its connections. */
async function relay(target: URL) {
  const sockets = new Set<Socket>();
  let silent = false;
  const server: Server = createServer(client => {
    const upstream = connect(Number(target.port), target.hostname);
    for (const socket of [client, upstream]) {
      sockets.add(socket);
      socket.on('error', () => socket.destroy());
    }
    client.on('data', data => silent || upstream.write(data));
    upstream.on('data', data => client.write(data));
    client.on('close', () => upstream.destroy());
    upstream.on('close', () => client.destroy());
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const url = new URL(target);
  url.port = String((server.address() as AddressInfo).port);
  const drop = () => sockets.forEach(socket => socket.destroy());
  return {
    url: url.toString(),
    drop,
    silence: (value: boolean) => (silent = value),
    close: () => {
      drop();
      server.close();
    },
  };
}

describe('/healthz', () => {
  let proxy: Awaited<ReturnType<typeof relay>>;
  let app: NestExpressApplication;
  beforeAll(async () => {
    proxy = await relay(new URL(await db.freshUrl()));
    app = await createApp(testConfig(proxy.url), { logger: false });
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });
  afterAll(async () => {
    await app.close();
    proxy.close();
  });

  const health = () => request(app.getHttpServer()).get('/healthz');

  it('survives a dropped idle connection and reconnects', async () => {
    await health().expect(200, { ok: true });
    proxy.drop();
    await vi.waitFor(async () => {
      await health().expect(200, { ok: true });
    });
  });

  it('answers 503 with a constant body when Postgres does not answer', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn');
    proxy.silence(true);
    const started = Date.now();
    const res = await health();
    expect(Date.now() - started).toBeLessThan(10_000); // with the limit of the pool: 11 s
    proxy.silence(false);
    expect(res.status).toBe(503);
    expect(res.body).toEqual({ ok: false });
    expect(warn.mock.calls).toEqual([['Postgres did not answer']]);
  });

  // Last: it closes the proxy.
  it('logs the error code, and nothing else of the error, when Postgres is unreachable', async () => {
    proxy.close();
    // The pool drops its idle connections, with its own warnings, before the check.
    await vi.waitFor(() => expect(app.get<Pool>(PG_POOL).totalCount).toBe(0));
    const warn = vi.spyOn(Logger.prototype, 'warn');
    await health().expect(503, { ok: false });
    expect(warn.mock.calls).toEqual([['Postgres did not answer (ECONNREFUSED)']]);
  });
});
