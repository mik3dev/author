import type { ServerConfig } from '../src/config.js';

export function testConfig(databaseUrl: string): ServerConfig {
  return {
    port: 3000,
    issuer: 'http://localhost:3000',
    secureCookies: false,
    trustProxyHops: 1,
    hibp: false,
    databaseUrl,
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
}
