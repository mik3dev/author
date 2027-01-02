import { generateKek } from '@mik3dev/auth-envelope';
import type { ServerConfig } from '../src/config.js';

// One per test file, so an app restarted on the same database opens its keys.
const kek = generateKek('aes-kw').key;

export function testConfig(databaseUrl: string): ServerConfig {
  return {
    port: 3000,
    issuer: 'http://localhost:3000',
    secureCookies: false,
    trustProxyHops: 1,
    hibp: false,
    loginLimitPerMinute: 30,
    auditRetentionDays: 550,
    databaseUrl,
    kek,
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
