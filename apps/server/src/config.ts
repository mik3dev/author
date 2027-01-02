import { readFileSync } from 'node:fs';

export interface ServerConfig {
  port: number;
  issuer: string;
  secureCookies: boolean;
  trustProxyHops: number;
  hibp: boolean;
  /** Per address, right or wrong. */
  loginLimitPerMinute: number;
  auditRetentionDays: number;
  databaseUrl: string;
  kek: string;
  ttl: {
    accessSec: number;
    idSec: number;
    refreshSec: number;
    refreshMaxSec: number;
    ssoSec: number;
    codeSec: number;
    requestSec: number;
  };
}

/** Injection token of the server's config. */
export const SERVER_CONFIG = Symbol('SERVER_CONFIG');

type Env = Readonly<Record<string, string | undefined>>;

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
// 43 base64url characters are exactly 32 bytes.
const KEK = /^[A-Za-z0-9_-]{43}$/;

// Errors name the variable only: never its value (it may be a secret).
const invalid = (name: string): never => {
  throw new Error(`invalid config: ${name}`);
};

function int(env: Env, name: string, fallback: number, min = 1, max = 2 ** 31 - 1): number {
  const value = env[name];
  if (value === undefined) return fallback;
  const n = /^(0|[1-9][0-9]*)$/.test(value) ? Number(value) : NaN;
  return n >= min && n <= max ? n : invalid(name);
}

function parseUrl(name: string, value: string | undefined): URL {
  return value !== undefined && URL.canParse(value) ? new URL(value) : invalid(name);
}

/** A canonical origin (no path, trailing slash or query), `https` unless the host is loopback. */
function issuer(env: Env): URL {
  const url = parseUrl('AUTHOR_ISSUER', env.AUTHOR_ISSUER);
  const secure =
    url.protocol === 'https:' || (url.protocol === 'http:' && LOOPBACK_HOSTS.has(url.hostname));
  return secure && url.origin === env.AUTHOR_ISSUER ? url : invalid('AUTHOR_ISSUER');
}

/** The content of the file that the variable points at, without one trailing newline. */
function fileContent(env: Env, name: string): string {
  const path = env[name];
  if (path === undefined) return invalid(name);
  try {
    return readFileSync(path, 'utf8').replace(/\r?\n$/, '');
  } catch {
    // The cause is dropped on purpose: it carries the variable's value.
    return invalid(name);
  }
}

function databaseUrl(env: Env): string {
  const url = parseUrl('DATABASE_URL', env.DATABASE_URL);
  if (url.protocol !== 'postgres:' && url.protocol !== 'postgresql:') invalid('DATABASE_URL');
  if (env.DATABASE_PASSWORD_FILE === undefined) return url.href;
  const password = fileContent(env, 'DATABASE_PASSWORD_FILE') || invalid('DATABASE_PASSWORD_FILE');
  url.password = encodeURIComponent(password);
  // The setter silently does nothing on a URL without a host.
  return url.password ? url.href : invalid('DATABASE_PASSWORD_FILE');
}

function kek(env: Env): string {
  const value = fileContent(env, 'KEK_FILE');
  return KEK.test(value) ? value : invalid('KEK_FILE');
}

function hibp(env: Env): boolean {
  const value = env.HIBP ?? '0';
  return value === '0' || value === '1' ? value === '1' : invalid('HIBP');
}

function ttl(env: Env): ServerConfig['ttl'] {
  return {
    accessSec: int(env, 'ACCESS_TTL_SEC', 300),
    idSec: int(env, 'ID_TTL_SEC', 43200),
    refreshSec: int(env, 'REFRESH_TTL_SEC', 604800),
    refreshMaxSec: int(env, 'REFRESH_MAX_SEC', 2592000),
    ssoSec: int(env, 'SSO_TTL_SEC', 43200),
    codeSec: 60,
    requestSec: 600,
  };
}

export function loadConfig(env: Env): ServerConfig {
  const url = issuer(env);
  return {
    port: int(env, 'PORT', 3000, 1, 65535),
    issuer: url.origin,
    secureCookies: url.protocol === 'https:',
    trustProxyHops: int(env, 'TRUST_PROXY_HOPS', 0, 0),
    hibp: hibp(env),
    loginLimitPerMinute: int(env, 'LOGIN_LIMIT_PER_MINUTE', 30),
    // 18 months. Under 90 days the table refuses the deletion.
    auditRetentionDays: int(env, 'AUDIT_RETENTION_DAYS', 550, 90, 36_500),
    databaseUrl: databaseUrl(env),
    kek: kek(env),
    ttl: ttl(env),
  };
}
