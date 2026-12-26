import type { NestExpressApplication } from '@nestjs/platform-express';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { ServerConfig } from './config.js';
import { createApp } from './create-app.js';

const config: ServerConfig = {
  port: 3000,
  issuer: 'http://localhost:3000',
  secureCookies: false,
  trustProxyHops: 1,
  hibp: false,
  databaseUrl: 'postgres://author@db:5432/author',
  kek: 'unused-here',
  ttl: {
    accessSec: 300,
    idSec: 43200,
    refreshSec: 604800,
    refreshMaxSec: 2592000,
    ssoSec: 43200,
    codeSec: 60,
    requestSec: 600,
  },
};

describe('createApp', () => {
  let app: NestExpressApplication;
  beforeAll(async () => {
    app = await createApp(config, { logger: false });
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
