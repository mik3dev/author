import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { loadConfig } from './config.js';

const dir = mkdtempSync(join(tmpdir(), 'author-config-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

let files = 0;
const file = (content: string): string => {
  const path = join(dir, `f${files++}`);
  writeFileSync(path, content);
  return path;
};

const kek = randomBytes(32).toString('base64url');
const env = (over: Record<string, string | undefined> = {}) => ({
  AUTHOR_ISSUER: 'https://auth.example.com',
  DATABASE_URL: 'postgres://author@db:5432/author',
  KEK_FILE: file(`${kek}\n`),
  ...over,
});
const envWithDbPassword = (password: string) =>
  env({ DATABASE_PASSWORD_FILE: file(`${password}\n`) });

describe('loadConfig', () => {
  it('applies the defaults', () => {
    expect(loadConfig(env())).toEqual({
      port: 3000,
      issuer: 'https://auth.example.com',
      secureCookies: true,
      trustProxyHops: 0,
      hibp: false,
      loginLimitPerMinute: 30,
      auditRetentionDays: 550,
      databaseUrl: 'postgres://author@db:5432/author',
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
    });
  });

  it('reads every override', () => {
    const config = loadConfig(
      env({
        PORT: '8080',
        TRUST_PROXY_HOPS: '2',
        HIBP: '1',
        LOGIN_LIMIT_PER_MINUTE: '100',
        AUDIT_RETENTION_DAYS: '90',
        ACCESS_TTL_SEC: '1',
        ID_TTL_SEC: '2',
        REFRESH_TTL_SEC: '3',
        REFRESH_MAX_SEC: '4',
        SSO_TTL_SEC: '5',
      }),
    );
    expect(config).toMatchObject({
      port: 8080,
      trustProxyHops: 2,
      hibp: true,
      loginLimitPerMinute: 100,
      auditRetentionDays: 90,
    });
    expect(config.ttl).toMatchObject({
      accessSec: 1,
      idSec: 2,
      refreshSec: 3,
      refreshMaxSec: 4,
      ssoSec: 5,
    });
  });

  it.each([
    'http://auth.example.com',
    'http://127.0.0.2',
    'https://auth.example.com/',
    'https://a.example/x',
    'https://a.example?x=1',
    'https://A.example',
    'https://a.example:443',
    'ftp://a',
    '',
    undefined,
  ])('rejects issuer %s', v =>
    expect(() => loadConfig(env({ AUTHOR_ISSUER: v }))).toThrow('invalid config: AUTHOR_ISSUER'),
  );

  it('allows http only on loopback, and then drops secure cookies', () => {
    for (const issuer of ['http://localhost:3000', 'http://127.0.0.1:3000', 'http://[::1]:3000']) {
      expect(loadConfig(env({ AUTHOR_ISSUER: issuer })).secureCookies).toBe(false);
    }
    expect(loadConfig(env({ AUTHOR_ISSUER: 'https://auth.example.com' })).secureCookies).toBe(true);
  });

  it('names the variable and never its value', () => {
    expect(() => loadConfig(env({ ACCESS_TTL_SEC: 'hunter2' }))).toThrow(
      /^invalid config: ACCESS_TTL_SEC$/,
    );
  });

  it.each([
    ['PORT', '0'],
    ['PORT', '65536'],
    ['TRUST_PROXY_HOPS', '-1'],
    ['HIBP', 'true'],
    ['LOGIN_LIMIT_PER_MINUTE', '0'],
    ['AUDIT_RETENTION_DAYS', '89'],
    ['AUDIT_RETENTION_DAYS', '36501'],
    ['AUDIT_RETENTION_DAYS', 'x'],
    ['AUDIT_RETENTION_DAYS', ''],
    ['ACCESS_TTL_SEC', '0'],
    ['ID_TTL_SEC', '1.5'],
    ['REFRESH_TTL_SEC', ''],
    ['REFRESH_MAX_SEC', '1e3'],
    ['SSO_TTL_SEC', '99999999999999999999'],
    ['DATABASE_URL', 'mysql://db/author'],
    ['DATABASE_URL', undefined],
    ['KEK_FILE', undefined],
    ['KEK_FILE', '/nonexistent/kek'],
    ['DATABASE_PASSWORD_FILE', '/nonexistent/password'],
  ])('rejects %s=%s', (name, value) => {
    expect(() => loadConfig(env({ [name]: value }))).toThrow(
      new RegExp(`^invalid config: ${name}$`),
    );
  });

  it.each([
    ['31 bytes', randomBytes(31).toString('base64url')],
    ['33 bytes', randomBytes(33).toString('base64url')],
    ['not base64url', '!'.repeat(43)],
    ['two trailing newlines', `${kek}\n\n`],
  ])('rejects a KEK of %s', (_name, content) => {
    expect(() => loadConfig(env({ KEK_FILE: file(content) }))).toThrow(
      /^invalid config: KEK_FILE$/,
    );
  });

  it('puts the password file content in the database url, encoded', () =>
    expect(loadConfig(envWithDbPassword('p@ss/1')).databaseUrl).toBe(
      'postgres://author:p%40ss%2F1@db:5432/author',
    ));

  it('rejects an empty password file', () => {
    expect(() => loadConfig(envWithDbPassword(''))).toThrow(
      /^invalid config: DATABASE_PASSWORD_FILE$/,
    );
  });

  it('rejects a password the database url cannot hold', () => {
    expect(() =>
      loadConfig({ ...envWithDbPassword('secret'), DATABASE_URL: 'postgres:///author' }),
    ).toThrow(/^invalid config: DATABASE_PASSWORD_FILE$/);
  });
});
