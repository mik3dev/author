import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { signJwt, StaticKeyStore } from '@mik3dev/auth-crypto';
import { createEnvelope, generateKek } from '@mik3dev/auth-envelope';
import { ENVELOPE, type Envelope } from '@mik3dev/nestjs-auth/envelope';
import { Logger } from '@nestjs/common';
import * as oidc from 'openid-client';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { addApp, type ParamChanges, toParams } from '../../test/apps.js';
import { addAccount, continuation, hiddenFields, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureLogs } from '../../test/logs.js';
import {
  exchange,
  firstTokens,
  newCode,
  newScene,
  newService,
  partsOf,
  refresh,
  refreshFamiliesOf,
  type Scene,
} from '../../test/token-client.js';
import type { AppInput } from '../apps/app-input.js';
import { AppsService } from '../apps/apps.service.js';
import { DbKeyStore } from '../keys/db-key-store.js';
import { newOpaque } from '../opaque.js';
import { SsoService } from '../sso/sso.service.js';
import { TokenIssuer } from '../tokens/token-issuer.js';
import { UsersRepository } from '../users/users.repository.js';

const HOUR = 3_600_000;
const OUT = 'https://app.example/out';
const EXPIRE = 'UPDATE sso_sessions SET expires_at = 1 WHERE sid = $1';
const RESTRICT = `UPDATE sso_sessions SET restricted = true, credential_hash = 'x' WHERE sid = $1`;
const CLEARED = [expect.stringMatching(/^author=; Path=\/; Expires=Thu, 01 Jan 1970 .*HttpOnly/)];

let server: TestServer;
let sso: SsoService;
beforeAll(async () => {
  server = await startServer();
  sso = server.app.get(SsoService);
});
afterAll(() => server.close());
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

type SignedIn = Scene & { hint: string; refreshToken: string };

/** Somebody who signed in to an app that has an address to come back to. */
async function signIn(changes: Partial<AppInput> = {}): Promise<SignedIn> {
  const scene = await newScene(server, {
    name: 'Notes',
    postLogoutRedirectUris: [OUT],
    ...changes,
  });
  const { body } = await exchange(server, scene, await newCode(server, scene)).expect(200);
  return { ...scene, hint: body.id_token, refreshToken: body.refresh_token };
}

const browser = (cookieValue?: string) =>
  request
    .agent(server.address)
    .set('accept', 'text/html')
    .set(cookieValue === undefined ? {} : { cookie: `author=${cookieValue}` });
const endSession = (cookieValue: string | undefined, params: ParamChanges = {}) =>
  browser(cookieValue).get(`/end-session?${toParams(params).toString()}`);
/** Sends the form of the question. */
const logout = (cookieValue: string | undefined, params: ParamChanges = {}) =>
  browser(cookieValue)
    .post('/logout')
    .set('origin', server.url)
    .type('form')
    .send(toParams(params).toString());

async function expectOpen({ cookieValue, session, ...scene }: Scene) {
  expect(await sso.find(cookieValue)).toEqual(session);
  expect(await refreshFamiliesOf(server, { cookieValue, session, ...scene })).toMatchObject({
    revoked: 0,
  });
}
async function expectEnded(scene: Scene) {
  const { rows } = await server.pool.query('SELECT FROM sso_sessions WHERE sid = $1', [
    scene.session.sid,
  ]);
  expect(rows).toEqual([]);
  const { all, revoked } = await refreshFamiliesOf(server, scene);
  expect(revoked).toBe(all);
}
const emailOf = async ({ grant }: Scene) =>
  (await server.app.get(UsersRepository).findById(grant.userId))!.email;

/** An ID token for the app of the scene, made some time ago. */
async function oldHint({ grant }: Scene, agoMs: number, changes: { sid?: string } = {}) {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() - agoMs });
  try {
    const user = { subject: grant.userId, ...grant, ...changes };
    return await server.app.get(TokenIssuer).idToken(user, undefined);
  } finally {
    vi.useRealTimers();
  }
}

/** The same token with other claims under the old signature. */
function withClaims(token: string, changes: Record<string, unknown>): string {
  const claims = JSON.stringify({ ...partsOf(token).claims, ...changes });
  return token.split('.').with(1, Buffer.from(claims).toString('base64url')).join('.');
}

/** The live hint of the scene, right in everything but the key that signed it. */
async function strangersHint({ hint }: SignedIn): Promise<string> {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 3072 });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const store = await StaticKeyStore.create([{ privateKey: pem }]);
  const { iss, aud, iat, exp, ...claims } = partsOf(hint).claims;
  return signJwt(await store.getActiveSigningKey(), claims, {
    issuer: String(iss),
    audience: String(aud),
    expiresIn: Number(exp) - Number(iat),
    typ: 'JWT',
  });
}

describe('/end-session with a hint for this session', () => {
  it('logs out directly with a hint for this session and returns to the app with state', async () => {
    const { lines } = captureLogs();
    const scene = await signIn();
    const params = {
      id_token_hint: scene.hint,
      client_id: scene.app.clientId,
      post_logout_redirect_uri: OUT,
      state: 'a b&c=é',
    };
    const res = await endSession(scene.cookieValue, params).expect(303);
    expect(res.headers.location).toBe(`${OUT}?state=a+b%26c%3D%C3%A9`);
    expect(res.headers['set-cookie']).toEqual(CLEARED);
    await expectEnded(scene);
    // Exactly this: neither the hint, the state nor the address.
    const { userId, clientId } = scene.grant;
    expect(lines().map(line => JSON.parse(line))).toEqual([{ event: 'logout', userId, clientId }]);
  });

  it('says that the user is signed out when the app gives no address', async () => {
    const scene = await signIn();
    const res = await endSession(scene.cookieValue, { id_token_hint: scene.hint, state: 's' });
    expect(res.status).toBe(200);
    expect(res.text).toContain('You are signed out');
    expect(res.text).toContain('<a href="/login">Sign in</a>');
    expect(res.text).not.toContain('http-equiv');
    expect(res.headers['set-cookie']).toEqual(CLEARED);
    await expectEnded(scene);
  });

  it('revokes the refresh tokens of every app in the session', async () => {
    const scene = await signIn();
    const others = await Promise.all(['Mail', 'Files'].map(name => newScene(server, { name })));
    const { userId, sid } = scene.grant;
    const inSession = others.map(other => ({ ...other, grant: { ...other.grant, userId, sid } }));
    const elsewhere = await sso.start(userId, { passwordHash: 'hash' });
    const outside = {
      ...others[0]!,
      grant: { ...others[0]!.grant, userId, sid: elsewhere.session.sid },
    };
    const tokensOf = async (of: Scene) => (await firstTokens(server, of)).refresh_token;
    const ended = await Promise.all(inSession.map(async of => ({ of, token: await tokensOf(of) })));
    const kept = await tokensOf(outside);
    await endSession(scene.cookieValue, { id_token_hint: scene.hint }).expect(200);
    for (const { of, token } of [{ of: scene, token: scene.refreshToken }, ...ended]) {
      expect((await refresh(server, of, token).expect(400)).body.error).toBe('invalid_grant');
    }
    await refresh(server, outside, kept).expect(200);
    expect(await sso.find(elsewhere.cookieValue)).toBeDefined();
  });

  it('also reaches tokens issued before a prompt=login', async () => {
    const scene = await signIn();
    const again = await sso.start(scene.grant.userId, {
      passwordHash: 'hash',
      previous: scene.cookieValue,
    });
    // Same sid, so the ID token of the first login is still a hint for this session.
    await endSession(again.cookieValue, { id_token_hint: scene.hint }).expect(200, /signed out/);
    await expectEnded(scene);
    await refresh(server, scene, scene.refreshToken).expect(400);
  });

  it('a code issued but not yet exchanged dies with the session', async () => {
    const scene = await signIn();
    const code = await newCode(server, scene);
    await endSession(scene.cookieValue, { id_token_hint: scene.hint }).expect(200);
    expect((await exchange(server, scene, code).expect(400)).body.error).toBe('invalid_grant');
  });

  it.each([
    ['https://app.example/out?tenant=a', 'https://app.example/out?tenant=a&state=s'],
    ['com.example.app:/signed-out', 'com.example.app:/signed-out?state=s'],
  ])('keeps %s as it was registered', async (uri, withState) => {
    for (const [state, location] of [
      ['s', withState],
      ['', uri],
    ] as const) {
      const scene = await signIn({ type: 'public', postLogoutRedirectUris: [uri] });
      const params = { id_token_hint: scene.hint, post_logout_redirect_uri: uri, state };
      await endSession(scene.cookieValue, params).expect(303).expect('location', location);
    }
  });

  it('works with the address that openid-client builds', async () => {
    const scene = await signIn();
    const config = await oidc.discovery(
      new URL(server.url),
      scene.app.clientId,
      undefined,
      undefined,
      {
        execute: [oidc.allowInsecureRequests],
        [oidc.customFetch]: (url, init) =>
          fetch(url.replace(server.url, server.address), init as RequestInit),
      },
    );
    const { pathname, search } = oidc.buildEndSessionUrl(config, {
      id_token_hint: scene.hint,
      post_logout_redirect_uri: OUT,
      state: 'xyz',
    });
    await browser(scene.cookieValue)
      .get(pathname + search)
      .expect(303)
      .expect('location', `${OUT}?state=xyz`);
    await expectEnded(scene);
  });

  it('takes both to the app when two arrive at the same time', async () => {
    const { lines } = captureLogs();
    const scene = await signIn();
    const params = { id_token_hint: scene.hint, post_logout_redirect_uri: OUT };
    const both = [1, 2].map(async () => endSession(scene.cookieValue, params));
    for (const { status, headers } of await Promise.all(both)) {
      expect([status, headers.location]).toEqual([303, OUT]);
    }
    expect(lines()).toHaveLength(1);
  });
});

describe('/end-session that has to ask', () => {
  const flip = (hint: string, part: number): string => {
    const parts = hint.split('.');
    const [first, ...rest] = parts[part]!;
    return parts.with(part, [first === 'A' ? 'B' : 'A', ...rest].join('')).join('.');
  };
  const unsigned = (hint: string): string => {
    const header = Buffer.from('{"alg":"none","typ":"JWT"}').toString('base64url');
    return `${header}.${hint.split('.')[1]}.`;
  };

  it.each<[string, (scene: SignedIn) => Promise<string | null> | string | null]>([
    ['no hint', () => null],
    ['expired hint', scene => oldHint(scene, 13 * HOUR)],
    ['hint from another session', scene => oldHint(scene, 0, { sid: randomUUID() })],
    ['tampered hint', ({ hint }) => flip(hint, 2)],
    ['tampered header', ({ hint }) => flip(hint, 0)],
    ['unsigned hint', ({ hint }) => unsigned(hint)],
    ['access token as hint', async scene => (await firstTokens(server, scene)).access_token],
    ['hint that is no token', () => 'x'],
  ])('asks first with %s', async (_, hintOf) => {
    const { lines } = captureLogs();
    const scene = await signIn();
    const fields = {
      client_id: scene.app.clientId,
      post_logout_redirect_uri: OUT,
      state: '"><script>\'`&amp;=é',
    };
    const params = { ...fields, id_token_hint: await hintOf(scene) };
    const res = await endSession(scene.cookieValue, params).expect(200);
    expect(res.text).toContain(`<strong>${await emailOf(scene)}</strong>`);
    expect(res.text).toContain('<strong>Notes</strong>');
    expect(res.text).toContain('<form method="post" action="/logout">');
    expect(res.text).toMatch(/<a [^>]*href="\/login"[^>]*>Stay signed in<\/a>/);
    expect(res.text).not.toContain('<script');
    expect(hiddenFields(res)).toEqual(fields);
    expect(res.headers).not.toHaveProperty('set-cookie');
    expect(lines()).toEqual([]);
    await expectOpen(scene);
  });

  it('names no app when none is known', async () => {
    const scene = await signIn();
    const res = await endSession(scene.cookieValue).expect(200);
    expect(res.text).toContain(await emailOf(scene));
    expect(res.text).not.toContain('Notes');
    expect(hiddenFields(res)).toEqual({});
  });

  it('knows the app by a hint from another session', async () => {
    const [scene, other] = [await signIn(), await signIn({ name: 'Mail' })];
    const params = { id_token_hint: other.hint, post_logout_redirect_uri: OUT };
    const res = await endSession(scene.cookieValue, params).expect(200);
    expect(res.text).toContain('<strong>Mail</strong>');
    expect(hiddenFields(res)).toEqual({
      client_id: other.app.clientId,
      post_logout_redirect_uri: OUT,
    });
    await Promise.all([expectOpen(scene), expectOpen(other)]);
  });

  it('does not take the word of a disabled app', async () => {
    const scene = await signIn();
    await server.app.get(AppsService).setDisabled(scene.app.clientId, true);
    const res = await endSession(scene.cookieValue, { id_token_hint: scene.hint }).expect(200);
    expect(res.text).not.toContain('Notes');
    expect(hiddenFields(res)).toEqual({});
    expect(await sso.find(scene.cookieValue)).toEqual(scene.session);
  });

  it('after confirming, returns only to a URI registered for client_id', async () => {
    const { lines } = captureLogs();
    const scene = await signIn();
    const other = await addApp(server, { postLogoutRedirectUris: ['https://other.example/'] });
    const params = { client_id: scene.app.clientId, post_logout_redirect_uri: OUT, state: 'a&b' };
    const fields = hiddenFields(await endSession(scene.cookieValue, params).expect(200));
    // A hidden field is input.
    const forged: ParamChanges[] = [
      { post_logout_redirect_uri: 'https://evil.example/' },
      { post_logout_redirect_uri: 'https://other.example/' },
      { client_id: other.clientId },
      { client_id: null },
      { client_id: null, id_token_hint: scene.hint }, // the question names the app by itself
    ];
    for (const changes of forged) {
      const refused = await logout(scene.cookieValue, { ...fields, ...changes }).expect(400);
      expect(refused.headers).not.toHaveProperty('set-cookie');
      expect(refused.text).not.toContain('http-equiv');
    }
    await expectOpen(scene);
    const res = await logout(scene.cookieValue, fields).expect(200);
    expect(res.text).toContain('You are signed out');
    expect(continuation(res)).toBe(`${OUT}?state=a%26b`);
    expect(res.headers).not.toHaveProperty('location');
    expect(res.headers['set-cookie']).toEqual(CLEARED);
    await expectEnded(scene);
    const { userId, clientId } = scene.grant;
    expect(lines().map(line => JSON.parse(line))).toEqual([{ event: 'logout', userId, clientId }]);
  });
});

// What `oidc-client-ts` sends from the second day on: a refresh gives an app no new ID token. The
// app of such a hint is worth as much as a `client_id`, which anybody can write, and no more.
describe('/end-session with a hint that does not verify, and no client_id', () => {
  it('asks after an expired hint, and then ends the session and returns to the app', async () => {
    const { lines } = captureLogs();
    const scene = await signIn();
    const id_token_hint = await oldHint(scene, 13 * HOUR);
    const params = { id_token_hint, post_logout_redirect_uri: OUT, state: 'a&b' };
    const page = await endSession(scene.cookieValue, params).expect(200);
    expect(page.text).toContain(`<strong>${await emailOf(scene)}</strong>`);
    expect(page.text).toContain('<strong>Notes</strong>');
    expect(page.headers).not.toHaveProperty('set-cookie');
    const fields = hiddenFields(page);
    expect(fields).toEqual({
      client_id: scene.app.clientId,
      post_logout_redirect_uri: OUT,
      state: 'a&b',
    });
    await expectOpen(scene);
    expect(lines()).toEqual([]);

    const res = await logout(scene.cookieValue, fields).expect(200);
    expect(continuation(res)).toBe(`${OUT}?state=a%26b`);
    expect(res.headers['set-cookie']).toEqual(CLEARED);
    await expectEnded(scene);
    await refresh(server, scene, scene.refreshToken).expect(400);
    const { userId, clientId } = scene.grant;
    expect(lines().map(line => JSON.parse(line))).toEqual([{ event: 'logout', userId, clientId }]);
  });

  it('returns to the app at once when nobody is signed in', async () => {
    const { lines } = captureLogs();
    const scene = await signIn();
    const id_token_hint = await oldHint(scene, 13 * HOUR);
    const params = { id_token_hint, post_logout_redirect_uri: OUT, state: 's' };
    for (const cookie of [undefined, newOpaque()]) {
      const res = await endSession(cookie, params).expect(303);
      expect(res.headers.location).toBe(`${OUT}?state=s`);
      expect(res.headers['set-cookie']).toEqual(CLEARED);
      await endSession(cookie, { id_token_hint }).expect(200, /You are signed out/);
    }
    await expectOpen(scene);
    expect(lines()).toEqual([]);
  });

  it('asks about an expired session, and does not say whose it was', async () => {
    const scene = await signIn();
    await server.pool.query(EXPIRE, [scene.session.sid]);
    const id_token_hint = await oldHint(scene, 13 * HOUR);
    const params = { id_token_hint, post_logout_redirect_uri: OUT };
    const res = await endSession(scene.cookieValue, params).expect(200);
    expect(res.text).toContain('Your session here has expired');
    expect(res.text).toContain('<strong>Notes</strong>');
    expect(res.text).not.toContain(await emailOf(scene));
    expect(res.headers).not.toHaveProperty('set-cookie');
    expect(await refreshFamiliesOf(server, scene)).toEqual({ all: 1, revoked: 0 });
    await logout(scene.cookieValue, hiddenFields(res)).expect(200);
    await expectEnded(scene);
  });

  // Each names this very session, which a hint of ours would end at once.
  it.each<[string, (scene: SignedIn) => Promise<string> | string]>([
    ['signed by somebody else', strangersHint],
    ['with a signature of another token', ({ hint }) => withClaims(hint, { sub: 'somebody' })],
    ['that is not signed', ({ hint }) => withClaims(hint, {}).split('.').with(2, '').join('.')],
  ])('ends nothing on the word of a hint %s', async (_, hintOf) => {
    const { lines } = captureLogs();
    const scene = await signIn();
    const id_token_hint = await hintOf(scene);
    expect(partsOf(id_token_hint).claims).toMatchObject({
      aud: scene.app.clientId,
      sid: scene.session.sid,
    });
    for (const uri of [OUT, null]) {
      const params = { id_token_hint, post_logout_redirect_uri: uri };
      const res = await endSession(scene.cookieValue, params).expect(200);
      expect(res.text).toContain('Sign out?');
      expect(res.text).toContain('<strong>Notes</strong>');
      expect(res.headers).not.toHaveProperty('set-cookie');
    }
    await expectOpen(scene);
    expect(lines()).toEqual([]);
  });

  it('says and ends nothing of the user of the hint', async () => {
    const [scene, other] = [await signIn(), await signIn({ name: 'Mail' })];
    const id_token_hint = await oldHint(other, 13 * HOUR);
    const res = await endSession(scene.cookieValue, { id_token_hint }).expect(200);
    expect(res.text).toContain(`<strong>${await emailOf(scene)}</strong>`);
    expect(res.text).toContain('<strong>Mail</strong>');
    for (const secret of [await emailOf(other), other.grant.userId, other.session.sid]) {
      expect(res.text).not.toContain(secret);
    }
    await logout(scene.cookieValue, hiddenFields(res)).expect(200);
    await expectEnded(scene);
    await expectOpen(other);
  });

  it('goes by the client_id when there is one', async () => {
    const [scene, other] = [await signIn(), await signIn({ name: 'Mail' })];
    const params = {
      id_token_hint: await oldHint(scene, 13 * HOUR),
      client_id: other.app.clientId,
    };
    const res = await endSession(scene.cookieValue, params).expect(200);
    expect(res.text).toContain('<strong>Mail</strong>');
    expect(res.text).not.toContain('Notes');
    expect(hiddenFields(res)).toEqual({ client_id: other.app.clientId });
  });

  it.each<[string, (scene: SignedIn) => Promise<string> | string]>([
    ['an unknown app', ({ hint }) => withClaims(hint, { aud: randomUUID() })],
    ['a text that is no client_id', ({ hint }) => withClaims(hint, { aud: 'x\0' })],
    ['a list', ({ hint, app }) => withClaims(hint, { aud: [app.clientId] })],
    [
      'a service',
      async ({ hint }) => withClaims(hint, { aud: (await newService(server)).app.clientId }),
    ],
    [
      'a disabled app',
      async scene => {
        await server.app.get(AppsService).setDisabled(scene.app.clientId, true);
        return oldHint(scene, 13 * HOUR);
      },
    ],
    ['nothing that can be read', () => 'x'],
  ])('is no hint when its audience is %s', async (_, hintOf) => {
    const scene = await signIn();
    const id_token_hint = await hintOf(scene);
    const page = await endSession(scene.cookieValue, { id_token_hint }).expect(200);
    expect(page.text).toContain('Sign out?');
    expect(page.text).not.toContain('Notes');
    expect(hiddenFields(page)).toEqual({});
    await endSession(undefined, { id_token_hint }).expect(200, /You are signed out/);
    const params = { id_token_hint, post_logout_redirect_uri: OUT };
    for (const cookie of [scene.cookieValue, undefined]) {
      const res = await endSession(cookie, params).expect(400);
      expect(res.text).toContain('needs a client_id, or an id_token_hint of a known application');
      expect(res.headers).not.toHaveProperty('location');
      expect(res.headers).not.toHaveProperty('set-cookie');
    }
    expect(await sso.find(scene.cookieValue)).toEqual(scene.session);
  });
});

describe('a request that is not right', () => {
  type Params = (scene: SignedIn) => Promise<ParamChanges> | ParamChanges;
  const NO_HINT = { id_token_hint: null };
  const WRONG: [string, Params][] = [
    ['unregistered URI', () => ({ post_logout_redirect_uri: 'https://evil.example/' })],
    ['a longer URI than the registered one', () => ({ post_logout_redirect_uri: `${OUT}/` })],
    ['unknown client_id', () => ({ ...NO_HINT, client_id: randomUUID() })],
    ['client_id that cannot be one', () => ({ ...NO_HINT, client_id: 'x\0' })],
    [
      'client_id of a service',
      async () => ({
        ...NO_HINT,
        client_id: (await newService(server)).app.clientId,
        post_logout_redirect_uri: null,
      }),
    ],
    [
      'client_id of a disabled app',
      async ({ app }) => {
        await server.app.get(AppsService).setDisabled(app.clientId, true);
        return { ...NO_HINT, post_logout_redirect_uri: null };
      },
    ],
    ['a URI of nobody', () => ({ ...NO_HINT, client_id: null })],
    ['repeated client_id', ({ app }) => ({ client_id: [app.clientId, app.clientId] })],
    ['repeated URI', () => ({ post_logout_redirect_uri: [OUT, OUT] })],
    ['repeated state', () => ({ state: ['a', 'b'] })],
  ];
  const ONLY_WITH_HINT: [string, Params][] = [
    [
      'client_id that does not match the hint',
      async () => ({
        client_id: (await addApp(server, { postLogoutRedirectUris: [OUT] })).clientId,
      }),
    ],
    ['repeated hint', ({ hint }) => ({ id_token_hint: [hint, hint] })],
    [
      'repeated hint that has expired',
      async scene => {
        const old = await oldHint(scene, 13 * HOUR);
        return { id_token_hint: [old, old], client_id: null };
      },
    ],
    [
      'a URI of another app than the one of an expired hint',
      async scene => {
        await addApp(server, { postLogoutRedirectUris: ['https://other.example/'] });
        return {
          id_token_hint: await oldHint(scene, 13 * HOUR),
          client_id: null,
          post_logout_redirect_uri: 'https://other.example/',
        };
      },
    ],
    [
      'unknown client_id, whatever an expired hint says',
      async scene => ({
        id_token_hint: await oldHint(scene, 13 * HOUR),
        client_id: randomUUID(),
      }),
    ],
  ];
  const paramsWith = async (scene: SignedIn, changes: Params): Promise<ParamChanges> => ({
    id_token_hint: scene.hint,
    client_id: scene.app.clientId,
    post_logout_redirect_uri: OUT,
    state: 'secret-state',
    ...(await changes(scene)),
  });

  it.each([...WRONG, ...ONLY_WITH_HINT])('never redirects with %s', async (_, changes) => {
    const scene = await signIn();
    const params = await paramsWith(scene, changes);
    for (const cookie of [scene.cookieValue, undefined]) {
      const res = await endSession(cookie, params).expect(400).expect('content-type', /html/);
      expect(res.headers).not.toHaveProperty('location');
      expect(res.headers).not.toHaveProperty('set-cookie');
      expect(res.text).not.toMatch(/http-equiv|evil|secret-state/);
    }
    expect(await sso.find(scene.cookieValue)).toEqual(scene.session);
  });

  it.each(WRONG)('ends nothing after confirming with %s', async (_, changes) => {
    const scene = await signIn();
    const params = await paramsWith(scene, changes);
    const res = await logout(scene.cookieValue, { ...params, ...NO_HINT }).expect(400);
    expect(res.headers).not.toHaveProperty('set-cookie');
    expect(res.text).not.toMatch(/http-equiv|evil|secret-state/);
    expect(await sso.find(scene.cookieValue)).toEqual(scene.session);
  });

  it('says what a URI without an app lacks', async () => {
    const scene = await signIn();
    const res = await endSession(scene.cookieValue, { post_logout_redirect_uri: OUT }).expect(400);
    expect(res.text).toContain('needs a client_id, or an id_token_hint of a known application');
  });

  it('is a failure of ours when the keys cannot be read, and not a bad hint', async () => {
    const logged = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const scene = await signIn();
    const { id } = server.app.get(DbKeyStore);
    vi.spyOn(id, 'getVerificationKeys').mockRejectedValueOnce(new Error('no keys'));
    const res = await endSession(scene.cookieValue, { id_token_hint: scene.hint }).expect(500);
    expect(res.text).toContain('Something went wrong');
    expect(logged).toHaveBeenCalledOnce();
    await expectOpen(scene);
  });
});

describe('/end-session when nobody is signed in', () => {
  it.each<[string, () => string | undefined]>([
    ['no cookie', () => undefined],
    ['an unknown cookie', () => newOpaque()],
  ])('works with %s', async (_, cookieOf) => {
    const { lines } = captureLogs();
    const page = await endSession(cookieOf()).expect(200);
    expect(page.text).toContain('You are signed out');
    expect(page.text).toContain('<a href="/login">Sign in</a>');
    expect(page.headers['set-cookie']).toEqual(CLEARED);
    const { clientId } = await addApp(server, { postLogoutRedirectUris: [OUT] });
    const params = { client_id: clientId, post_logout_redirect_uri: OUT, state: 's' };
    const res = await endSession(cookieOf(), params).expect(303);
    expect(res.headers.location).toBe(`${OUT}?state=s`);
    expect(res.headers['set-cookie']).toEqual(CLEARED);
    const confirmed = await logout(cookieOf(), params).expect(200);
    expect(continuation(confirmed)).toBe(`${OUT}?state=s`);
    expect(lines()).toEqual([]);
  });

  it.each([
    ['a restricted', [RESTRICT]],
    ['a restricted, expired', [RESTRICT, EXPIRE]],
  ])('has nothing to ask with %s session', async (_, changes) => {
    const { lines } = captureLogs();
    const scene = await signIn();
    for (const change of changes) await server.pool.query(change, [scene.session.sid]);
    const elsewhere = await oldHint(scene, 0, { sid: randomUUID() });
    const page = await endSession(scene.cookieValue, { id_token_hint: elsewhere }).expect(200);
    expect(page.text).toContain('You are signed out');
    expect(page.headers['set-cookie']).toEqual(CLEARED);
    expect(lines()).toEqual([]);
  });

  it.each([
    ['an expired', EXPIRE],
    ['a restricted', RESTRICT],
  ])('ends %s session with a hint for it', async (_, change) => {
    const scene = await signIn();
    await server.pool.query(change, [scene.session.sid]);
    const params = { id_token_hint: scene.hint, post_logout_redirect_uri: OUT };
    await endSession(scene.cookieValue, params).expect(303).expect('location', OUT);
    await expectEnded(scene);
    await refresh(server, scene, scene.refreshToken).expect(400);
  });

  it('ends nothing with a hint alone: the browser must have the session', async () => {
    const scene = await signIn();
    const res = await endSession(undefined, { id_token_hint: scene.hint }).expect(200);
    expect(res.text).toContain('You are signed out');
    await expectOpen(scene);
  });
});

// The usual logout of the next day. The cookie is the only way to what the apps still have.
describe('/end-session when the session has expired', () => {
  async function signInAndExpire(): Promise<SignedIn> {
    const scene = await signIn();
    await server.pool.query(EXPIRE, [scene.session.sid]);
    return scene;
  }

  it.each<[string, (scene: SignedIn) => Promise<string> | null]>([
    ['no hint', () => null],
    ['an expired hint', scene => oldHint(scene, 13 * HOUR)],
    ['a hint from another session', scene => oldHint(scene, 0, { sid: randomUUID() })],
  ])('asks with %s, and ends nothing yet', async (_, hintOf) => {
    const { lines } = captureLogs();
    const scene = await signInAndExpire();
    const fields = { client_id: scene.app.clientId, post_logout_redirect_uri: OUT, state: 's' };
    const params = { ...fields, id_token_hint: await hintOf(scene) };
    const res = await endSession(scene.cookieValue, params).expect(200);
    expect(res.text).toContain('Your session here has expired');
    expect(res.text).toContain('<strong>Notes</strong>');
    expect(res.text).toContain('<form method="post" action="/logout">');
    expect(res.text).toContain('<a href="/login">Sign in again</a>');
    expect(hiddenFields(res)).toEqual(fields);
    // Nobody is signed in here: whoever reads this is not told who was.
    expect(res.text).not.toContain(await emailOf(scene));
    expect(res.text).not.toMatch(/You are signed|Stay signed in/);
    expect(res.headers).not.toHaveProperty('set-cookie');
    expect(await refreshFamiliesOf(server, scene)).toEqual({ all: 1, revoked: 0 });
    expect(lines()).toEqual([]);
  });

  it('after confirming, ends it with its refresh tokens and returns to the app', async () => {
    const { lines } = captureLogs();
    const scene = await signInAndExpire();
    const params = { client_id: scene.app.clientId, post_logout_redirect_uri: OUT };
    const fields = hiddenFields(await endSession(scene.cookieValue, params).expect(200));
    const res = await logout(scene.cookieValue, fields).expect(200);
    expect(continuation(res)).toBe(OUT);
    expect(res.headers['set-cookie']).toEqual(CLEARED);
    await expectEnded(scene);
    await refresh(server, scene, scene.refreshToken).expect(400);
    const { userId, clientId } = scene.grant;
    expect(lines().map(line => JSON.parse(line))).toEqual([{ event: 'logout', userId, clientId }]);
  });

  it('a visit, which any site can cause, does not keep a later logout from its tokens', async () => {
    const account = await addAccount(server);
    const tab = openBrowser(server);
    await login(tab, account).expect(303);
    const { rows } = await server.pool.query('SELECT sid FROM sso_sessions WHERE user_id = $1', [
      account.id,
    ]);
    const { sid } = rows[0];
    const scene = await newScene(server, {}, { userId: account.id, sid });
    const { refresh_token: token } = await firstTokens(server, scene);
    await server.pool.query(EXPIRE, [sid]);
    await tab.get('/end-session').expect(200);
    await login(tab, account).expect(303);
    await tab.get('/end-session').expect(200, /You are signed in as/);
    await tab.post('/logout').expect(200, /You are signed out/);
    await refresh(server, scene, token).expect(400);
  });
});

describe('the other ways in', () => {
  /** A form post from the page of an app: another site, and no cookie. */
  const post = (path: string, params: ParamChanges) =>
    browser()
      .post(path)
      .set({ origin: 'https://app.example', 'sec-fetch-site': 'cross-site' })
      .type('form')
      .send(toParams(params).toString());

  const addressOf = async (params: ParamChanges): Promise<string> =>
    String((await post('/end-session', params).expect(303)).headers.location);
  /** What a request is sealed with, and for, by an envelope of this server. */
  const SEALED = /^\/end-session\?sealed=[A-Za-z0-9._-]+$/;
  const MINUTE = 60_000;

  it('POST /end-session answers 303 to the same request as GET, with nothing of it to read', async () => {
    const scene = await signIn();
    const params = {
      id_token_hint: scene.hint,
      client_id: scene.app.clientId,
      post_logout_redirect_uri: OUT,
      state: 'a b&c=é',
    };
    const extra = { logout_hint: 'ada', ui_locales: 'es', other: 'x', client_secret: '' };
    const res = await post('/end-session', { ...params, ...extra }).expect(303);
    expect(res.headers).not.toHaveProperty('set-cookie');
    const address = String(res.headers.location);
    expect(address).toMatch(SEALED);
    for (const part of scene.hint.split('.')) expect(address).not.toContain(part);
    await expectOpen(scene);
    const { headers } = await browser(scene.cookieValue).get(address).expect(303);
    expect(headers.location).toBe(`${OUT}?state=a+b%26c%3D%C3%A9`);
    await expectEnded(scene);
  });

  it('POST /end-session without a hint leads to the question', async () => {
    const scene = await signIn();
    const fields = { client_id: scene.app.clientId, post_logout_redirect_uri: OUT, state: 's' };
    const res = await browser(scene.cookieValue)
      .get(await addressOf(fields))
      .expect(200);
    expect(res.text).toContain(`<strong>${await emailOf(scene)}</strong>`);
    expect(hiddenFields(res)).toEqual(fields);
    await expectOpen(scene);
  });

  /** The page that sends the user back to the app. Nothing has happened. */
  async function expectStartAgain(scene: SignedIn, sealed: string) {
    const params = { sealed, id_token_hint: scene.hint };
    const res = await endSession(scene.cookieValue, params).expect(400);
    expect(res.text).toContain('Start again from your app');
    expect(res.headers).not.toHaveProperty('location');
    expect(res.headers).not.toHaveProperty('set-cookie');
    await expectOpen(scene);
  }
  const sealedIn = (address: string): string =>
    new URL(address, server.url).searchParams.get('sealed')!;

  it('the address of a POST is good for 5 minutes', async () => {
    const scene = await signIn();
    const now = Date.now();
    vi.useFakeTimers({ toFake: ['Date'], now });
    const address = await addressOf({ state: 's' });
    vi.setSystemTime(now + 5 * MINUTE);
    await expectStartAgain(scene, sealedIn(address));
    vi.setSystemTime(now + 5 * MINUTE - 1);
    await browser(scene.cookieValue)
      .get(address)
      .expect(200, /Sign out\?/);
  });

  it('takes only what a POST has sealed', async () => {
    const scene = await signIn();
    const sealed = sealedIn(await addressOf({ state: 's' }));
    const own = server.app.get<Envelope>(ENVELOPE);
    const content = (await own.open(sealed, 'end-session')).toString();
    const key = generateKek('aes-kw').key;
    const foreign = createEnvelope({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] });
    for (const bad of [
      'x',
      sealed.slice(0, -4),
      `${sealed}AAAA`,
      await own.seal(content, 'secret:end-session'),
      await foreign.seal(content, 'end-session'),
    ]) {
      await expectStartAgain(scene, bad);
    }
  });

  // Proxies commonly take 8 KB for the first line of a request, and the body may have 10.
  it('POST /end-session refuses what would not fit into an address', async () => {
    const scene = await signIn();
    const params = { id_token_hint: scene.hint, client_id: scene.app.clientId };
    const lengths: number[] = [];
    for (const length of [4096, 4500, 5000, 5500, 8500]) {
      const res = await post('/end-session', { ...params, state: 'x'.repeat(length) });
      if (res.status === 303) lengths.push(String(res.headers.location).length);
      else {
        expect(res.status).toBe(400);
        expect(res.text).toContain('too long');
        expect(res.headers).not.toHaveProperty('location');
      }
    }
    expect(lengths.length).toBeGreaterThanOrEqual(1); // of a state as long as /authorize takes
    expect(lengths.length).toBeLessThan(5);
    expect(Math.max(...lengths)).toBeLessThanOrEqual(8000);
  });

  it('POST /end-session without parameters goes to the plain address', async () => {
    await post('/end-session', {}).expect(303).expect('location', '/end-session');
  });

  it('POST /end-session refuses a repeated parameter at once', async () => {
    const res = await post('/end-session', { state: ['a', 'b'] }).expect(400);
    expect(res.headers).not.toHaveProperty('location');
  });

  it('POST /logout is only for our own forms', async () => {
    const scene = await signIn();
    const res = await post('/logout', {}).set('cookie', `author=${scene.cookieValue}`).expect(403);
    expect(res.headers).not.toHaveProperty('set-cookie');
    await expectOpen(scene);
  });

  it('GET /logout goes to the question', async () => {
    const scene = await signIn();
    await browser(scene.cookieValue)
      .get('/logout?state=s')
      .expect(303)
      .expect('location', '/end-session');
    await expectOpen(scene);
  });
});
