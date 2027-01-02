import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { type AddressInfo, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateKek } from '@mik3dev/auth-envelope';
import { Logger } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import type { Pool } from 'pg';
import { vi } from 'vitest';
import { loadConfig, type ServerConfig } from '../src/config.js';
import { createApp } from '../src/create-app.js';
import { PG_POOL } from '../src/db/pool.js';
import { usePgTestDb } from './test-db.js';

// At import time: it registers an afterAll, which Vitest only accepts outside tests and hooks.
const db = usePgTestDb();
const SETUP_CODE = /^Setup code: (.+)$/;

export interface TestServer {
  /** The issuer: what appears in tokens, redirects and `Origin`. */
  url: string;
  /**
   * Where to connect to. Not by name: among many parallel lookups of `localhost`, macOS now and then
   * takes 5 seconds.
   */
  address: string;
  app: NestExpressApplication;
  pool: Pool;
  /** The code of the log line; undefined when the server printed none. */
  setupCode: string | undefined;
  /** What it logged until it listened. */
  startLines: string[];
  close(): Promise<void>;
}

/**
 * A port of 127.0.0.1, held until `release`: an app's configuration names its port before it boots,
 * and whatever takes it meanwhile would receive the tests' requests. Release right before listening
 * on 127.0.0.1 only: there a port that was taken after all is EADDRINUSE. A server on `::` would
 * start anyway, and lose the requests to 127.0.0.1 without a word.
 */
export async function holdPort(): Promise<{ port: number; release(): Promise<void> }> {
  const probe = createServer().listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const { port } = probe.address() as AddressInfo;
  const release = async (): Promise<void> => {
    if (probe.listening) await once(probe.close(), 'close');
  };
  return { port, release };
}

async function writeKek(): Promise<{ dir: string; file: string }> {
  const dir = await mkdtemp(join(tmpdir(), 'author-test-'));
  const file = join(dir, 'kek');
  await writeFile(file, generateKek('aes-kw').key, { mode: 0o600 });
  return { dir, file };
}

async function boot(
  config: ServerConfig,
  release: () => Promise<void>,
): Promise<Pick<TestServer, 'app' | 'setupCode' | 'startLines'>> {
  const log = vi.spyOn(Logger.prototype, 'log');
  try {
    const app = await createApp(config, { logger: false });
    await release();
    await app.listen(config.port, '127.0.0.1').catch(async (error: unknown) => {
      await app.close();
      throw error;
    });
    const startLines = log.mock.calls.map(([message]) => String(message));
    const line = startLines.map(message => SETUP_CODE.exec(message)).find(Boolean);
    return { app, setupCode: line?.[1], startLines };
  } finally {
    log.mockRestore();
  }
}

/** A listening server on a fresh schema, with one trusted proxy hop (tests choose their IP). */
export async function startServer(
  overrides: Partial<ServerConfig['ttl']> = {},
  databaseParams: Record<string, string> = {},
  env: Record<string, string> = {},
): Promise<TestServer> {
  const { port, release } = await holdPort();
  const url = `http://localhost:${port}`;
  const kek = await writeKek();
  const removeKek = (): Promise<void> => rm(kek.dir, { recursive: true, force: true });
  try {
    const config = loadConfig({
      PORT: String(port),
      AUTHOR_ISSUER: url,
      DATABASE_URL: await db.freshUrl(databaseParams),
      KEK_FILE: kek.file,
      TRUST_PROXY_HOPS: '1',
      ...env,
    });
    const booting = { ...config, ttl: { ...config.ttl, ...overrides } };
    const { app, ...started } = await boot(booting, release);
    const close = (): Promise<void> => app.close().finally(removeKek);
    const address = `http://127.0.0.1:${port}`;
    return { url, address, app, pool: app.get<Pool>(PG_POOL), ...started, close };
  } catch (error) {
    await Promise.all([release(), removeKek()]);
    throw error;
  }
}
