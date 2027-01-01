import { randomUUID } from 'node:crypto';
import { keyStoreResolver, type SigningAlgorithm, verifyJwt } from '@mik3dev/auth-crypto';
import { createEnvelope } from '@mik3dev/auth-envelope';
import { AuthenticationService } from '@mik3dev/nestjs-auth';
import type { Pool } from 'pg';
import { beforeAll, describe, expect, it } from 'vitest';
import { testConfig } from '../../test/test-config.js';
import { usePgTestDb } from '../../test/test-db.js';
import { AuditLog } from '../audit/audit-log.js';
import { DbKeyStore } from '../keys/db-key-store.js';
import { sha256Hex } from '../opaque.js';
import { PgRefreshTokenStore } from './pg-refresh-token.store.js';
import { PgTokenRevocationStore } from './pg-token-revocation.store.js';
import { issuerOptions, TokenIssuer, type UserGrant } from './token-issuer.js';

const db = usePgTestDb();
const API = 'https://api.example';
const base = testConfig('postgres://unused');
// Unlike any default, so that a lifetime that is not passed on shows.
const config = {
  ...base,
  ttl: { ...base.ttl, accessSec: 111, idSec: 222, refreshSec: 3333, refreshMaxSec: 44444 },
};

let pool: Pool;
let keys: DbKeyStore;
let revocations: PgTokenRevocationStore;
let issuer: TokenIssuer;
beforeAll(async () => {
  pool = await db.freshPool();
  const envelope = createEnvelope({
    keks: [{ id: 'k1', mode: 'aes-kw', key: config.kek, current: true }],
  });
  keys = await DbKeyStore.open(pool, envelope, { retireAfterMs: { access: 1, id: 1 } });
  revocations = new PgTokenRevocationStore(pool);
  const refreshTokens = new PgRefreshTokenStore(pool, new AuditLog(pool));
  const options = issuerOptions(config, keys, refreshTokens, revocations);
  const { keyStore } = options;
  const auth = new AuthenticationService(keyStore, options, refreshTokens, Date.now, revocations);
  issuer = new TokenIssuer(options, auth, keys, config);
});

const grantOf = (changes: Partial<UserGrant> = {}): UserGrant => ({
  subject: randomUUID(),
  clientId: randomUUID(),
  sid: randomUUID(),
  audience: API,
  scope: ['openid', 'notes:read'],
  amr: ['pwd'],
  authTimeMs: 1_700_000_000_999.5,
  ...changes,
});

const verify = (token: string, audience: string, algorithm: SigningAlgorithm, typ: string) =>
  verifyJwt(token, keyStoreResolver(keys.keyStore), {
    issuer: config.issuer,
    audience,
    algorithms: [algorithm],
    typ: { values: [typ] },
  });
const accessClaims = (token: string, audience = API) =>
  verify(token, audience, 'Ed25519', 'at+jwt');

const storedFor = async ({ subject }: UserGrant) =>
  (await pool.query('SELECT * FROM refresh_tokens WHERE subject = $1', [subject])).rows;

describe('TokenIssuer.issueForUser', () => {
  it.each([true, false])('signs what the grant says (refresh token: %s)', async withRefresh => {
    const grant = grantOf();
    const before = Math.floor(Date.now() / 1000);
    const issued = await issuer.issueForUser(grant, withRefresh);
    const claims = await accessClaims(issued.accessToken);
    expect(claims).toEqual({
      iss: config.issuer,
      aud: API,
      sub: grant.subject,
      client_id: grant.clientId,
      sid: grant.sid,
      scope: 'openid notes:read',
      amr: ['pwd'],
      auth_time: 1_700_000_000, // whole seconds, rounded down
      iat: expect.any(Number),
      exp: Number(claims.iat) + 111,
      jti: issued.jti,
    });
    expect(claims.iat).toBeGreaterThanOrEqual(before);
    expect(issued).toMatchObject({
      expiresIn: 111,
      scope: ['openid', 'notes:read'],
      accessExpiresAt: Number(claims.exp) * 1000,
    });
  });

  it('gives the access token the same claims with and without a refresh token', async () => {
    const grant = grantOf();
    const names = async (withRefresh: boolean) => {
      const { accessToken } = await issuer.issueForUser(grant, withRefresh);
      return Object.keys(await accessClaims(accessToken)).sort();
    };
    expect(await names(false)).toEqual(await names(true));
  });

  it.each([API, null])('stores the refresh token with its lifetimes (audience %s)', async aud => {
    const grant = grantOf({ audience: aud });
    const before = Date.now();
    const { refreshToken, familyId, accessToken } = await issuer.issueForUser(grant, true);
    const after = Date.now();
    await accessClaims(accessToken, aud ?? config.issuer);
    const [row, ...others] = await storedFor(grant);
    expect(others).toEqual([]);
    expect(row).toMatchObject({
      token_hash: sha256Hex(refreshToken!),
      family_id: familyId,
      client_id: grant.clientId,
      sid: grant.sid,
    });
    expect(row.expires_at).toBeGreaterThanOrEqual(before + 3_333_000);
    expect(row.expires_at).toBeLessThanOrEqual(after + 3_333_000);
    expect(row.family_expires_at).toBeGreaterThanOrEqual(before + 44_444_000);
    expect(row.family_expires_at).toBeLessThanOrEqual(after + 44_444_000);
  });

  it('gives and stores no refresh token when it is not asked for one', async () => {
    const grant = grantOf({ audience: null });
    const issued = await issuer.issueForUser(grant, false);
    expect(issued).not.toHaveProperty('refreshToken');
    expect(issued).not.toHaveProperty('familyId');
    await accessClaims(issued.accessToken, config.issuer);
    expect(await storedFor(grant)).toEqual([]);
  });
});

describe('TokenIssuer.issueForService', () => {
  const service = { clientId: randomUUID(), audience: API };

  it('signs for the app itself, with nothing about a person', async () => {
    const issued = await issuer.issueForService(service, ['jobs:read', 'jobs:run']);
    const claims = await accessClaims(issued.accessToken);
    expect(claims).toEqual({
      iss: config.issuer,
      aud: API,
      sub: service.clientId,
      client_id: service.clientId,
      scope: 'jobs:read jobs:run',
      iat: expect.any(Number),
      exp: Number(claims.iat) + 111,
      jti: issued.jti,
    });
    expect(issued).toEqual({
      accessToken: expect.any(String),
      expiresIn: 111,
      scope: ['jobs:read', 'jobs:run'],
      jti: expect.any(String),
      accessExpiresAt: Number(claims.exp) * 1000,
    });
  });

  it('leaves the scope out when there is none', async () => {
    const issued = await issuer.issueForService(service, []);
    expect(await accessClaims(issued.accessToken)).not.toHaveProperty('scope');
    expect(issued.scope).toEqual([]);
  });
});

describe('TokenIssuer.idToken', () => {
  it('is for the client, signed with RS256, and carries no profile data', async () => {
    const grant = grantOf();
    const token = await issuer.idToken(grant, 'n-1');
    const claims = await verify(token, grant.clientId, 'RS256', 'JWT');
    expect(claims).toEqual({
      iss: config.issuer,
      aud: grant.clientId,
      sub: grant.subject,
      sid: grant.sid,
      amr: ['pwd'],
      auth_time: 1_700_000_000,
      nonce: 'n-1',
      iat: expect.any(Number),
      exp: Number(claims.iat) + 222,
    });
  });

  it('has no nonce when none was sent', async () => {
    const grant = grantOf();
    const claims = await verify(
      await issuer.idToken(grant, undefined),
      grant.clientId,
      'RS256',
      'JWT',
    );
    expect(claims).not.toHaveProperty('nonce');
  });
});

describe('TokenIssuer.revoke', () => {
  it('revokes the refresh family and the access token', async () => {
    const grant = grantOf();
    const issued = await issuer.issueForUser(grant, true);
    const other = await issuer.issueForUser(grant, true);
    await issuer.revoke(issued);
    const { rows } = await pool.query('SELECT family_id FROM revoked_families');
    expect(rows.map(row => row.family_id)).toEqual([issued.familyId]);
    expect(await revocations.isRevoked(issued.jti, issued.accessExpiresAt - 1)).toBe(true);
    expect(await revocations.isRevoked(other.jti, Date.now())).toBe(false);
  });

  it('does what it can with what the code produced so far', async () => {
    await issuer.revoke({});
    const { jti, accessExpiresAt } = await issuer.issueForUser(grantOf(), false);
    await issuer.revoke({ jti, accessExpiresAt });
    expect(await revocations.isRevoked(jti, Date.now())).toBe(true);
  });
});
