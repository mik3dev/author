import { once } from 'node:events';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { DemoConfig } from './config.js';
import { internalFetch } from './oidc.js';

const config: DemoConfig = {
  port: 3001,
  publicUrl: 'http://localhost:3001',
  issuer: 'http://localhost:3000',
  internalIssuerUrl: 'http://author:3000',
  insecureHttp: true,
};

function spyFetch() {
  const spy = vi.fn<typeof fetch>(async () => new Response());
  vi.stubGlobal('fetch', spy);
  return spy;
}

describe('internalFetch', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('rewrites only the issuer origin', async () => {
    const spy = spyFetch();
    const send = internalFetch(config);
    const init = { method: 'POST', headers: { a: 'b' }, body: 'x=1' };
    await send('http://localhost:3000/token?a=1&b=%2F', init);
    expect(spy).toHaveBeenLastCalledWith('http://author:3000/token?a=1&b=%2F', {
      ...init,
      redirect: 'manual',
    });
    await send(new URL('http://localhost:3000//evil.example/x'));
    expect(spy.mock.lastCall?.[0]).toBe('http://author:3000//evil.example/x');
  });

  it.each([
    'http://localhost:30001/token',
    'http://localhost.evil.example:3000/token',
    'http://localhost:3000@evil.example/token',
    'https://localhost:3000/token',
    'http://127.0.0.1:3000/token',
  ])('leaves %s alone', async url => {
    const spy = spyFetch();
    const init = { method: 'POST' };
    await internalFetch(config)(url, init);
    expect(spy).toHaveBeenCalledExactlyOnceWith(url, init);
  });

  it('rejects what only looks like the issuer and is no URL, without sending it', async () => {
    const spy = spyFetch();
    const send = internalFetch(config);
    await expect(send('http://localhost:3000.evil.example/token')).rejects.toThrow(TypeError);
    expect(spy).not.toHaveBeenCalled();
  });

  it('keeps the method, the headers and the body of a Request', async () => {
    const spy = spyFetch();
    const request = new Request('http://localhost:3000/token', {
      method: 'POST',
      headers: { a: 'b' },
      body: 'x=1',
    });
    await internalFetch(config)(request);
    const sent = spy.mock.lastCall?.[0] as Request;
    expect([sent.url, sent.method, sent.headers.get('a'), await sent.text()]).toEqual([
      'http://author:3000/token',
      'POST',
      'b',
      'x=1',
    ]);
  });

  it('does not follow a redirect of the internal address', async () => {
    let requests = 0;
    const server: Server = createServer((_req, res) => {
      requests += 1;
      res.writeHead(302, { location: '/elsewhere' }).end();
    }).listen(0, '127.0.0.1');
    await once(server, 'listening');
    const { port } = server.address() as AddressInfo;
    const send = internalFetch({ ...config, internalIssuerUrl: `http://127.0.0.1:${port}` });
    const response = await send('http://localhost:3000/token');
    expect([response.status, requests]).toEqual([302, 1]);
    server.close();
  });
});
