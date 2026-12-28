import type { PoolClient } from 'pg';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { hiddenFields } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { loginUntilWaitedFor, untilBlockedBy } from '../../test/locks.js';
import {
  exchange,
  newCode,
  newScene,
  refresh,
  refreshFamiliesOf,
  type Scene,
} from '../../test/token-client.js';
import { newOpaque } from '../opaque.js';
import { SsoService } from '../sso/sso.service.js';
import { CodeStore } from '../tokens/code-store.js';

let server: TestServer;
let sso: SsoService;
beforeAll(async () => {
  server = await startServer();
  sso = server.app.get(SsoService);
});
afterAll(() => server.close());
afterEach(() => {
  vi.restoreAllMocks();
});

async function signIn() {
  const scene = await newScene(server);
  const { body } = await exchange(server, scene, await newCode(server, scene)).expect(200);
  return { ...scene, hint: String(body.id_token), refreshToken: String(body.refresh_token) };
}
type SignedIn = Awaited<ReturnType<typeof signIn>>;

const asked = ({ cookieValue, hint }: SignedIn) =>
  request(server.address)
    .get('/end-session')
    .query({ id_token_hint: hint })
    .set({ accept: 'text/html', cookie: `author=${cookieValue}` });
const confirmed = ({ cookieValue }: SignedIn) =>
  request(server.address)
    .post('/logout')
    .set({ accept: 'text/html', cookie: `author=${cookieValue}`, origin: server.url });
const sessionsOf = async ({ grant }: Scene) =>
  (await server.pool.query('SELECT sid FROM sso_sessions WHERE user_id = $1', [grant.userId])).rows;

/** Sends the request while a reset of the user's own password is about to end. */
async function duringOwnReset(scene: SignedIn, send: typeof asked | typeof confirmed) {
  const reset = await server.pool.connect();
  try {
    await reset.query('BEGIN');
    const { cookieValue, session, grant } = scene;
    const kept = { sid: session.sid, cookieValue, newCookieValue: newOpaque() };
    await sso.endAllForUser(grant.userId, reset, kept);
    const answer = send(scene).then(res => res);
    await untilBlockedBy(server.pool, reset);
    await reset.query('COMMIT');
    return await answer;
  } finally {
    reset.release(true);
  }
}

describe("a logout during a reset of one's own password", () => {
  it('asks when it came with a hint: the hint is for the session as it was', async () => {
    const scene = await signIn();
    const res = await duringOwnReset(scene, asked);
    expect(res.status).toBe(200);
    expect(res.text).toContain('Stay signed in');
    expect(hiddenFields(res)).toEqual({ client_id: scene.app.clientId });
    expect(res.headers).not.toHaveProperty('set-cookie');
    expect(await sso.find(scene.cookieValue)).toBeDefined();
  });

  it('ends the session under its new sid when the user confirmed', async () => {
    const scene = await signIn();
    const res = await duringOwnReset(scene, confirmed);
    expect(res.text).toContain('You are signed out');
    expect(await sessionsOf(scene)).toEqual([]);
  });
});

describe.each([
  ['with a hint', asked],
  ['after confirming', confirmed],
])('a logout %s', (_, send) => {
  const SIGNED_OUT = /You are signed out/;

  it('ends the session of a login in the same browser that is about to end', async () => {
    const scene = await signIn();
    const login = await loginUntilWaitedFor(sso, server.pool, {
      userId: scene.grant.userId,
      previous: scene.cookieValue,
    });
    await Promise.all([login.done, send(scene).expect(200, SIGNED_OUT)]);
    expect(await sessionsOf(scene)).toEqual([]);
    await refresh(server, scene, scene.refreshToken).expect(400);
  });

  it('is not survived by a code exchange in progress', async () => {
    const scene = await signIn();
    const code = await newCode(server, scene);
    const codes = server.app.get(CodeStore);
    const consume = codes.consume.bind(codes);
    vi.spyOn(codes, 'consume').mockImplementationOnce(async value => {
      const result = await consume(value);
      await send(scene).expect(200, SIGNED_OUT);
      return result;
    });
    expect((await exchange(server, scene, code).expect(400)).body.error).toBe('invalid_grant');
    expect(await refreshFamiliesOf(server, scene)).toEqual({ all: 2, revoked: 2 });
  });

  it('waits for a code that is being made, and removes it', async () => {
    const scene = await signIn();
    let answer: Promise<unknown> | undefined;
    const issuing = await server.pool.connect();
    try {
      await issuing.query('BEGIN');
      expect(await sso.hold(issuing, scene.session)).toBe(true);
      await server.app.get(CodeStore).create(scene.grant, issuing as PoolClient);
      answer = send(scene).then(res => res);
      await untilBlockedBy(server.pool, issuing);
      await issuing.query('COMMIT');
      await answer;
    } finally {
      issuing.release(true);
    }
    const { rows } = await server.pool.query(
      'SELECT FROM authorization_codes WHERE sid = $1 AND used_at IS NULL',
      [scene.session.sid],
    );
    expect(rows).toEqual([]);
  });
});
