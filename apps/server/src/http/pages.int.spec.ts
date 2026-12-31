import { once } from 'node:events';
import { get as httpGet, type IncomingMessage } from 'node:http';
import { Logger } from '@nestjs/common';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { startServer, type TestServer } from '../../test/harness.js';
import { UsersRepository } from '../users/users.repository.js';

const CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
});
afterAll(() => server.close());
afterEach(() => {
  vi.restoreAllMocks();
});

const get = (path: string, accept = 'text/html') =>
  request(server.address).get(path).set('accept', accept);

describe('pages', () => {
  it.each([
    ['/setup', 200],
    ['/assets/app.css', 200],
    ['/assets/missing.css', 404],
    ['/missing', 404],
    ['/healthz', 200],
  ])('sends the CSP and Referrer-Policy above (%s)', async (path, status) => {
    const res = await get(path).expect(status);
    expect(res.headers['content-security-policy']).toBe(CSP);
    expect(res.headers['referrer-policy']).toBe('same-origin');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    if (res.headers['content-type']?.startsWith('text/html')) {
      expect(res.headers['cache-control']).toBe('no-store');
    }
  });

  it('sends the headers also when Express answers alone: a request target without a path', async () => {
    const { port } = new URL(server.url);
    const [res] = (await once(httpGet({ host: '127.0.0.1', port, path: 'x://y' }), 'response')) as [
      IncomingMessage,
    ];
    res.resume();
    expect(res.statusCode).toBe(404);
    expect(res.headers['content-security-policy']).toBe("default-src 'none'"); // Express's own
    expect(res.headers['referrer-policy']).toBe('same-origin');
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('serves the stylesheet from /assets/, cacheable, and pages with a layout', async () => {
    const css = await get('/assets/app.css').expect('content-type', /text\/css/);
    expect(css.headers['cache-control']).not.toBe('no-store');
    const { text } = await get('/setup');
    expect(text).toContain('<html lang="en">');
    expect(text).toContain('<link rel="stylesheet" href="/assets/app.css">');
    expect(text).not.toMatch(/<script|<style| style=/);
  });

  it.each(['jwks.json', 'openid-configuration', 'oauth-authorization-server'])(
    'lets caches keep /.well-known/%s for five minutes',
    async name => {
      const res = await get(`/.well-known/${name}`).expect(200);
      expect(res.headers['cache-control']).toBe('public, max-age=300');
      expect(res.headers.vary).toContain('Origin'); // or a cache would mix up who may read it
    },
  );

  it('answers errors with a page or with the constant body, by Accept', async () => {
    const page = await get('/nope-secret')
      .expect(404)
      .expect('content-type', /text\/html/);
    expect(page.text).toContain('Page not found');
    expect(page.text).not.toContain('nope-secret');
    const json = await get('/nope-secret', 'application/json').expect(404);
    expect(json.body).toEqual({ message: 'invalid request' });
  });

  it('renders a page for a body it cannot parse', async () => {
    const res = await request(server.address)
      .post('/setup')
      .set('accept', 'text/html')
      .type('form')
      .send(`pad=${'x'.repeat(11_000)}`)
      .expect(413)
      .expect('content-type', /text\/html/);
    expect(res.headers['content-security-policy']).toBe(CSP);
    expect(res.text).not.toContain('xxxx');
  });

  // No endpoint takes JSON, so nothing reads it: right, broken or too large, it is a missing form.
  it.each([
    ['/setup', 400, 'text/html', '<h1>Set up author</h1>'],
    ['/login', 401, 'text/html', '<h1>Sign in</h1>'],
    ['/authorize', 400, 'text/html', '<h1>This app cannot sign you in</h1>'],
    ['/token', 400, 'application/json', '{"error":"invalid_request","error_description":"The body'],
    [
      '/revoke',
      400,
      'application/json',
      '{"error":"invalid_request","error_description":"The body',
    ],
  ])('answers a JSON body to %s as one without a form', async (path, status, type, text) => {
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    for (const body of ['{"email":["secret"]}', '{"secret', `"${'secret'.repeat(3000)}"`]) {
      const res = await request(server.address)
        .post(path)
        .set({ accept: 'text/html', origin: server.url, 'content-type': 'application/json' })
        .send(body);
      expect([res.status, res.type]).toEqual([status, type]);
      expect(res.text).toContain(text);
      expect(res.text).not.toContain('"secret');
    }
    expect(error).not.toHaveBeenCalled();
  });

  it('logs an unexpected error and never shows it', async () => {
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    vi.spyOn(server.app.get(UsersRepository), 'hasAdmin').mockRejectedValue(
      new Error('internal detail'),
    );
    const res = await get('/setup').expect(500);
    expect(res.text).toContain('Something went wrong');
    expect(res.text).not.toContain('internal detail');
    expect(String(error.mock.calls[0])).toContain('internal detail');
  });
});
