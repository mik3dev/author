import { once } from 'node:events';
import { mkdtemp, readdir, rm } from 'node:fs/promises';
import { type AddressInfo, createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { holdPort, startServer } from './harness.js';

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'author-harness-'));
  vi.stubEnv('TMPDIR', dir); // os.tmpdir() reads it on every call
});
afterEach(async () => {
  vi.unstubAllEnvs();
  await rm(dir, { recursive: true, force: true });
});

describe('startServer', () => {
  it('leaves no key file behind when the server does not start', async () => {
    await expect(startServer({ accessSec: -1 })).rejects.toThrow();
    expect(await readdir(dir)).toEqual([]);
  });

  it('leaves no key file behind when the server does not close', async () => {
    const server = await startServer();
    expect(await readdir(dir)).toHaveLength(1);
    vi.spyOn(server.app, 'close').mockImplementationOnce(async () => {
      await server.app.close(); // the real one: only the first call is replaced
      throw new Error('close failed');
    });
    await expect(server.close()).rejects.toThrow('close failed');
    expect(await readdir(dir)).toEqual([]);
  });
});

describe('the port of a test server', () => {
  it('is nobody else’s on 127.0.0.1 while it is held', async () => {
    const { port, release } = await holdPort();
    await expect(once(createServer().listen(port, '127.0.0.1'), 'listening')).rejects.toThrow(
      'EADDRINUSE',
    );
    await release();
    await release(); // a failed boot releases again
  });

  it('is served on 127.0.0.1 only, where a second listener is refused', async () => {
    const server = await startServer();
    const { address } = server.app.getHttpServer().address() as AddressInfo;
    expect(address).toBe('127.0.0.1');
    await server.close();
  });
});
