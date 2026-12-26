import { createPublicKey, type JsonWebKey, randomUUID, verify } from 'node:crypto';
import type request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { type Account, addAccount, type Browser, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureEvents } from '../../test/logs.js';
import { DbKeyStore } from '../keys/db-key-store.js';
import { TokenIssuer, type UserGrant } from '../tokens/token-issuer.js';

const KEYS = '/console/keys';
const ROTATE = `${KEYS}/rotate`;
const MINUTE = 60_000;

let server: TestServer;
let keys: DbKeyStore;
let ada: Account;
let admin: Browser;
beforeAll(async () => {
  server = await startServer();
  keys = server.app.get(DbKeyStore);
  ada = await addAccount(server, { isAdmin: true });
  admin = openBrowser(server);
  await login(admin, ada).expect(303);
});
afterAll(() => server.close());
afterEach(() => {
  vi.restoreAllMocks();
});

const rotate = (browser: Browser = admin) => browser.post(ROTATE).type('form').send({});
/** As htmx asks. */
const htmx = <T extends request.Test>(test: T): T =>
  test.set('hx-request', 'true').set('accept', '*/*') as T;
const rows = async () => (await server.pool.query('SELECT * FROM signing_keys ORDER BY kid')).rows;
/** As if the last rotation had been this long before it was, or after it when negative. */
const age = (ms: number) =>
  server.pool.query('UPDATE signing_keys SET retired_at_ms = retired_at_ms - $1', [ms]);

const kidOf = async (line: 'access' | 'id', status: 'active' | 'next'): Promise<string> => {
  const key = (await keys.list()).find(k => k.line === line && k.status === status);
  return key?.kid ?? expect.unreachable(`no ${status} ${line} key`);
};

const grant: UserGrant = {
  subject: randomUUID(),
  clientId: 'client',
  sid: randomUUID(),
  audience: null,
  scope: ['openid'],
  amr: ['pwd'],
  authTimeMs: Date.now(),
};

/** One token of each line. */
async function sign(): Promise<{ access: string; id: string }> {
  const issuer = server.app.get(TokenIssuer);
  const { accessToken } = await issuer.issueForUser(grant, false);
  return { access: accessToken, id: await issuer.idToken(grant, undefined) };
}

const headerOf = (token: string) =>
  JSON.parse(Buffer.from(token.split('.')[0]!, 'base64url').toString()) as {
    kid: string;
    alg: string;
  };

/** What an app does: finds the key in the published JWKS and checks the signature. Not our code. */
async function verifies(token: string): Promise<boolean> {
  const jwks = await openBrowser(server).get('/.well-known/jwks.json').expect(200);
  const { kid, alg } = headerOf(token);
  const jwk = (jwks.body as { keys: (JsonWebKey & { kid: string })[] }).keys.find(
    key => key.kid === kid,
  );
  if (jwk === undefined) return false;
  const [header, payload, signature] = token.split('.') as [string, string, string];
  return verify(
    alg === 'EdDSA' || alg === 'Ed25519' ? null : 'sha256',
    Buffer.from(`${header}.${payload}`),
    createPublicKey({ key: jwk, format: 'jwk' }),
    Buffer.from(signature, 'base64url'),
  );
}

describe('access to the keys page', () => {
  it('is closed to anonymous and to non-admin users', async () => {
    const before = await rows();
    const anonymous = openBrowser(server);
    await anonymous.get(KEYS).expect(303).expect('location', '/login');
    await rotate(anonymous).expect(401);
    const browser = openBrowser(server);
    await login(browser, await addAccount(server)).expect(303);
    await browser.get(KEYS).expect(403);
    await rotate(browser).expect(403);
    expect(await rows()).toEqual(before);
  });

  it('refuses a rotation posted from another site', async () => {
    const before = await rows();
    await rotate().set('origin', 'https://evil.example').expect(403);
    expect(await rows()).toEqual(before);
  });
});

describe('the keys page', () => {
  it('lists the keys of both lines, without any key material', async () => {
    const { text } = await admin.get(KEYS).expect(200);
    expect(text).toContain('Access tokens');
    expect(text).toContain('ID tokens');
    expect(text).toContain('Ed25519');
    expect(text).toContain('RS256');
    for (const { kid } of await keys.list()) expect(text).toContain(kid);
    expect(text).toMatch(/<time datetime="\d{4}-\d\d-\d\dT[^"]+Z">/);
    expect(text).toContain(`method="post" action="${ROTATE}"`);
    for (const row of await rows()) {
      const jwk = row.public_jwk as { x?: string; n?: string };
      expect(text).not.toContain(jwk.x ?? jwk.n);
      expect(text).not.toContain(row.sealed_private);
    }
  });

  it('is marked in the navigation', async () => {
    const { text } = await admin.get(KEYS).expect(200);
    expect(text).toContain('<a href="/console/keys" aria-current="page">');
    expect(text.match(/aria-current/g)).toHaveLength(1);
  });

  it('leads a GET of the rotation address back to the list, without rotating', async () => {
    const before = await rows();
    await admin.get(ROTATE).expect(303).expect('location', KEYS);
    expect(await rows()).toEqual(before);
  });
});

describe('rotating from the console', () => {
  it('makes next active, and what was signed before still verifies through the JWKS', async () => {
    await age(15 * MINUTE);
    const before = await sign();
    const next = { access: await kidOf('access', 'next'), id: await kidOf('id', 'next') };
    const retired = { access: headerOf(before.access).kid, id: headerOf(before.id).kid };
    const events = captureEvents('keys.rotated');

    await rotate().expect(303).expect('location', `${KEYS}?notice=rotated`);

    expect(events()).toEqual([
      { event: 'keys.rotated', adminId: ada.id, accessKid: next.access, idKid: next.id },
    ]);
    expect(await verifies(before.access)).toBe(true);
    expect(await verifies(before.id)).toBe(true);
    const after = await sign();
    expect([headerOf(after.access).kid, headerOf(after.id).kid]).toEqual([next.access, next.id]);
    expect(await verifies(after.access)).toBe(true);
    expect(await verifies(after.id)).toBe(true);

    const { text } = await admin.get(`${KEYS}?notice=rotated`).expect(200);
    expect(text).toContain('Keys rotated.');
    expect(text).toContain(retired.access);
    expect(text).toContain(retired.id);
    expect(text.match(/>Retiring</g)!.length).toBeGreaterThanOrEqual(2);
  });

  it('prints no notice that is not on its list', async () => {
    const { text } = await admin.get(`${KEYS}?notice=<b>pwned</b>`).expect(200);
    expect(text).not.toContain('pwned');
    expect(text).not.toContain('role="status"');
  });

  it('answers 429 with an explanation to a second rotation within 15 minutes', async () => {
    await age(15 * MINUTE);
    await rotate().expect(303);
    const before = await rows();
    const events = captureEvents('keys.rotated');
    const res = await htmx(rotate()).expect(429);
    const retryAfter = Number(res.headers['retry-after']);
    expect(retryAfter).toBeGreaterThan(14 * 60);
    expect(retryAfter).toBeLessThanOrEqual(15 * 60);
    expect(res.headers['hx-push-url']).toBe(KEYS);
    expect(res.text).toContain('role="alert"');
    expect(res.text).toContain('less than 15 minutes ago');
    expect(res.text).toMatch(
      /possible after <time datetime="[^"]+">\d{4}-\d\d-\d\d \d\d:\d\d UTC</,
    );
    expect(await rows()).toEqual(before);
    expect(events()).toEqual([]);
  });

  it('lets one of two posts at once rotate, and logs it once', async () => {
    await age(15 * MINUTE);
    const next = { accessKid: await kidOf('access', 'next'), idKid: await kidOf('id', 'next') };
    const events = captureEvents('keys.rotated');
    const answers = await Promise.all([rotate(), rotate()]);
    expect(answers.map(({ status }) => status).sort()).toEqual([303, 429]);
    expect(events()).toEqual([{ event: 'keys.rotated', adminId: ada.id, ...next }]);
  });

  it('says that the clock was ahead, not that it is too soon', async () => {
    await age(-60 * MINUTE);
    const before = await rows();
    const res = await rotate().expect(409);
    expect(res.text).toContain('clock');
    expect(res.text).not.toContain('less than 15 minutes ago');
    expect(res.headers['retry-after']).toBeUndefined();
    expect(await rows()).toEqual(before);
    await age(2 * 60 * MINUTE);
  });

  it('changes nothing when it fails halfway', async () => {
    await age(15 * MINUTE);
    const signed = await sign();
    // Not the retiring ones: `age` also moved the end of their retirement.
    const current = async () => (await keys.list()).filter(key => key.status !== 'retiring');
    const [before, listed] = [await rows(), await current()];
    // Fails after the old keys were retired and next was promoted, on the second new key.
    await server.pool.query(`
      CREATE FUNCTION refuse_id_key() RETURNS trigger LANGUAGE plpgsql
        AS $$ BEGIN IF NEW.line = 'id' THEN RAISE 'no'; END IF; RETURN NEW; END $$;
      CREATE TRIGGER refuse_id_key BEFORE INSERT ON signing_keys
        FOR EACH ROW EXECUTE FUNCTION refuse_id_key()`);
    const events = captureEvents('keys.rotated');
    try {
      await rotate().expect(500);
    } finally {
      await server.pool.query('DROP TRIGGER refuse_id_key ON signing_keys');
      await server.pool.query('DROP FUNCTION refuse_id_key');
    }
    expect(await rows()).toEqual(before);
    expect(await current()).toEqual(listed);
    expect(events()).toEqual([]);
    expect(await verifies(signed.access)).toBe(true);
    expect(await verifies(signed.id)).toBe(true);
    const after = await sign();
    expect(headerOf(after.access).kid).toBe(headerOf(signed.access).kid);
    expect(headerOf(after.id).kid).toBe(headerOf(signed.id).kid);
    await rotate().expect(303);
  });
});
