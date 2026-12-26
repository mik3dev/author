import { describe, expect, it } from 'vitest';
import { loadConfig } from './config.js';

const env = {
  DEMO_URL: 'https://demo.example',
  AUTHOR_ISSUER: 'https://id.example',
};

describe('the config', () => {
  it('has defaults for the port, the internal URL and the insecure flag', () => {
    expect(loadConfig(env)).toEqual({
      port: 3001,
      publicUrl: 'https://demo.example',
      issuer: 'https://id.example',
      internalIssuerUrl: 'https://id.example',
      insecureHttp: false,
    });
  });

  it('refuses an http issuer unless DEMO_INSECURE_HTTP=1', () => {
    const local = { DEMO_URL: 'http://localhost:3001', AUTHOR_ISSUER: 'http://localhost:3000' };
    expect(() => loadConfig(local)).toThrow(/AUTHOR_ISSUER.*https.*DEMO_INSECURE_HTTP=1/);
    expect(() => loadConfig({ ...local, DEMO_INSECURE_HTTP: '0' })).toThrow(/DEMO_INSECURE_HTTP=1/);
    expect(loadConfig({ ...local, DEMO_INSECURE_HTTP: '1' })).toMatchObject({
      issuer: 'http://localhost:3000',
      insecureHttp: true,
    });
  });

  it('refuses an http internal URL too, without the flag', () => {
    expect(() => loadConfig({ ...env, AUTHOR_INTERNAL_URL: 'http://author:3000' })).toThrow(
      /AUTHOR_INTERNAL_URL.*DEMO_INSECURE_HTTP=1/,
    );
  });

  it.each(['DEMO_URL', 'AUTHOR_ISSUER', 'AUTHOR_INTERNAL_URL'])(
    'wants %s to be an origin',
    name => {
      for (const value of ['', 'demo', 'ftp://x.example', 'https://x.example/', 'https://x/a']) {
        expect(() => loadConfig({ ...env, [name]: value })).toThrow(name);
      }
    },
  );

  it.each(['DEMO_URL', 'AUTHOR_ISSUER'])('needs %s', name => {
    expect(() => loadConfig({ ...env, [name]: undefined })).toThrow(name);
  });

  it.each([
    ['PORT', '0'],
    ['PORT', 'http'],
    ['PORT', '65536'],
    ['DEMO_INSECURE_HTTP', 'true'],
  ])('refuses %s=%s', (name, value) => {
    expect(() => loadConfig({ ...env, [name]: value })).toThrow(name);
  });
});
