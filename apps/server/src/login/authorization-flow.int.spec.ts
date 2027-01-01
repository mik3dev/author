import { randomUUID } from 'node:crypto';
import { Logger } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { ACTOR, appInput, CALLBACK, CHALLENGE, editApp } from '../../test/apps.js';
import { loginUntilWaitedFor, untilBlockedBy } from '../../test/locks.js';
import { testConfig } from '../../test/test-config.js';
import { usePgTestDb } from '../../test/test-db.js';
import type { AppInput } from '../apps/app-input.js';
import { type AppRecord, AppsRepository } from '../apps/apps.repository.js';
import { AppsService } from '../apps/apps.service.js';
import { AuditLog } from '../audit/audit-log.js';
import { PageException } from '../http/error-pages.filter.js';
import type { AuthorizationRequest } from '../oauth/authorize-request.js';
import { newOpaque } from '../opaque.js';
import { type SsoSession, SsoService } from '../sso/sso.service.js';
import { CodeStore } from '../tokens/code-store.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import { UsersRepository } from '../users/users.repository.js';
import { AuthorizationFlow } from './authorization-flow.js';

const db = usePgTestDb();
Logger.overrideLogger(false); // each change of an app logs a line
const config = testConfig('postgres://unused');
const MINUTE = 60_000;

let pool: Pool;
let users: UsersRepository;
let apps: AppsService;
let sso: SsoService;
let codes: CodeStore;
let flow: AuthorizationFlow;
beforeAll(async () => {
  pool = await db.freshPool();
  users = new UsersRepository(pool);
  const refreshTokens = new PgRefreshTokenStore(pool, new AuditLog(pool));
  sso = new SsoService(pool, config, refreshTokens);
  codes = new CodeStore(pool, config);
  const repository = new AppsRepository(pool);
  apps = new AppsService(pool, repository, refreshTokens);
  flow = new AuthorizationFlow(pool, repository, sso, codes, config);
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const later = (ms: number) => vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + ms });

interface Scene {
  app: AppRecord;
  input: AppInput;
  session: SsoSession;
  cookieValue: string;
  request: AuthorizationRequest;
  id: string;
}

/** A signed-in user with a request waiting for them. */
async function scene(changes: Partial<AuthorizationRequest> = {}): Promise<Scene> {
  const input = appInput({ audience: 'https://api.example', extraScopes: ['notes:read'] });
  const { app } = await apps.create(input, ACTOR);
  const user = await users.create({
    email: `${randomUUID()}@example.com`,
    name: 'Ada',
    passwordHash: 'hash',
    isAdmin: false,
    mustChangePassword: false,
  });
  if (user === 'duplicate') return expect.unreachable();
  const { session, cookieValue } = await sso.start(user.id, { passwordHash: 'hash' });
  const request: AuthorizationRequest = {
    clientId: app.clientId,
    redirectUri: CALLBACK,
    state: 'x&y',
    nonce: 'n',
    codeChallenge: CHALLENGE,
    scope: ['openid', 'notes:read'],
    audience: 'https://api.example',
    ...changes,
  };
  return { app, input, session, cookieValue, request, id: await flow.save(request) };
}

const codesOf = async ({ app }: Scene) =>
  (await pool.query('SELECT * FROM authorization_codes WHERE client_id = $1', [app.clientId])).rows;
const isStored = async ({ id }: Scene) =>
  (await pool.query('SELECT FROM authorization_requests WHERE id = $1', [id])).rowCount === 1;
const outcomeOf = (promise: Promise<string>) =>
  promise.catch((error: unknown) =>
    error instanceof PageException ? error.page.title : Promise.reject(error),
  );
const START_AGAIN = 'Start again from your app';

const EDITS: [string, (s: Scene) => Promise<unknown>][] = [
  ['was deleted', ({ app }) => apps.delete(app.clientId, ACTOR)],
  ['was disabled', ({ app }) => apps.setDisabled(app.clientId, true, ACTOR)],
  [
    'lost the redirect URI',
    ({ app, input }) =>
      editApp(apps, app.clientId, { ...input, redirectUris: ['https://app.example/other'] }),
  ],
  [
    'has another audience',
    ({ app, input }) => editApp(apps, app.clientId, { ...input, audience: null }),
  ],
  ['lost a scope', ({ app, input }) => editApp(apps, app.clientId, { ...input, extraScopes: [] })],
];

describe('AuthorizationFlow.save and load', () => {
  it('returns the stored request with its app and when it was made', async () => {
    const before = Date.now();
    const { id, request, app } = await scene({ maxAgeSec: 5, prompt: 'login', loginHint: 'ñ' });
    expect(id).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const loaded = await flow.load(id);
    const createdAtMs = expect.any(Number);
    expect(loaded).toEqual({ request, app, createdAtMs, confirmedSid: null });
    expect(loaded?.createdAtMs).toBeGreaterThanOrEqual(before);
  });

  it('knows a request for 10 minutes', async () => {
    const { id, session } = await scene();
    expect(await flow.load(newOpaque())).toBeUndefined();
    later(10 * MINUTE - 1000);
    expect(await flow.load(id)).toBeDefined();
    later(1000);
    expect(await flow.load(id)).toBeUndefined();
    expect(await outcomeOf(flow.complete(id, session))).toBe(START_AGAIN);
    expect(await outcomeOf(flow.refuse(id, 'login_required'))).toBe(START_AGAIN);
  });

  it.each(EDITS)('does not know the request when the app %s', async (_, edit) => {
    const current = await scene();
    await edit(current);
    expect(await flow.load(current.id)).toBeUndefined();
    expect(await outcomeOf(flow.complete(current.id, current.session))).toBe(START_AGAIN);
    expect(await outcomeOf(flow.refuse(current.id, 'login_required'))).toBe(START_AGAIN);
    expect(await codesOf(current)).toEqual([]);
  });
});

describe('AuthorizationFlow.complete', () => {
  it('gives the app a code for this user and session', async () => {
    const current = await scene();
    const { app, session, request } = current;
    const url = new URL(await flow.complete(current.id, session));
    expect(url.origin + url.pathname).toBe(CALLBACK);
    const code = url.searchParams.get('code')!;
    expect(Object.fromEntries(url.searchParams)).toEqual({
      code,
      state: 'x&y',
      iss: config.issuer,
    });
    expect(await codes.find(code)).toEqual({
      clientId: app.clientId,
      redirectUri: CALLBACK,
      codeChallenge: CHALLENGE,
      nonce: 'n',
      scope: request.scope,
      audience: 'https://api.example',
      userId: session.userId,
      sid: session.sid,
      authTimeMs: session.authTimeMs,
      amr: ['pwd'],
    });
  });

  it('completes a request once, also with 10 at the same time', async () => {
    const current = await scene();
    const all = Array.from({ length: 10 }, () =>
      outcomeOf(flow.complete(current.id, current.session)),
    );
    const outcomes = await Promise.all(all);
    expect(outcomes.filter(outcome => outcome === START_AGAIN)).toHaveLength(9);
    expect(await codesOf(current)).toHaveLength(1);
  });

  it.each<[string, (s: Scene) => Promise<unknown>]>([
    ['was ended', ({ cookieValue }) => sso.end(cookieValue)],
    ['expired', async () => later(12 * 60 * MINUTE)],
    ['belongs to a disabled user', ({ session }) => users.setDisabled(session.userId, true)],
    [
      'is restricted',
      ({ session }) =>
        pool.query(
          `UPDATE sso_sessions SET restricted = true, credential_hash = 'x' WHERE sid = $1`,
          [session.sid],
        ),
    ],
  ])('goes back to the login, and consumes nothing, when the session %s', async (_, change) => {
    const current = await scene();
    await change(current);
    // The request must outlive the session here.
    await pool.query('UPDATE authorization_requests SET expires_at = 1e15 WHERE id = $1', [
      current.id,
    ]);
    expect(await flow.complete(current.id, current.session)).toBe(`/login?request=${current.id}`);
    expect(await isStored(current)).toBe(true);
    expect(await codesOf(current)).toEqual([]);
  });
});

describe('AuthorizationFlow.refuse', () => {
  it('tells the app, and forgets the request', async () => {
    const current = await scene();
    const url = new URL(await flow.refuse(current.id, 'login_required'));
    expect(url.origin + url.pathname).toBe(CALLBACK);
    expect(Object.fromEntries(url.searchParams)).toEqual({
      error: 'login_required',
      error_description: expect.any(String),
      state: 'x&y',
      iss: config.issuer,
    });
    expect(await isStored(current)).toBe(false);
    expect(await codesOf(current)).toEqual([]);
  });
});

describe('a completion that races a change', () => {
  const RACES: [string, (s: Scene) => Promise<unknown>][] = [
    ['a logout', ({ cookieValue }) => sso.end(cookieValue)],
    [
      'a disabled user',
      ({ session: { userId } }) =>
        users.setDisabled(userId, true, client => sso.endAllForUser(userId, client)),
    ],
    ...EDITS.map(([name, edit]): [string, (s: Scene) => Promise<unknown>] => [
      `an app that ${name}`,
      edit,
    ]),
  ];
  // The completion holds its locks: the change has to wait, sees the code, and removes it.
  it.each(RACES)('%s waits for the code, and removes it', async (_, change) => {
    const current = await scene();
    const create = codes.create.bind(codes);
    let changed: Promise<unknown> | undefined;
    vi.spyOn(codes, 'create').mockImplementationOnce(async (grant, client) => {
      changed = change(current);
      await untilBlockedBy(pool, client as PoolClient); // throws unless the change waits
      return create(grant, client);
    });
    expect(await flow.complete(current.id, current.session)).toContain('code=');
    await changed;
    expect(changed).toBeDefined();
    expect(await codesOf(current)).toEqual([]);
  });

  // The change came first and has not ended yet: the completion has to wait for it.
  it.each<[string, string, (s: Scene) => string, (s: Scene) => string]>([
    [
      'a logout',
      'DELETE FROM sso_sessions WHERE sid = $1',
      ({ session }) => session.sid,
      ({ id }) => `/login?request=${id}`,
    ],
    [
      'a disabled user',
      'UPDATE users SET disabled = true WHERE id = $1',
      ({ session }) => session.userId,
      ({ id }) => `/login?request=${id}`,
    ],
    [
      'a disabled app',
      'UPDATE apps SET disabled = true WHERE client_id = $1',
      ({ app }) => app.clientId,
      () => START_AGAIN,
    ],
  ])('waits for %s in progress, and gives no code', async (_, sql, key, expected) => {
    const current = await scene();
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(sql, [key(current)]);
      const outcome = outcomeOf(flow.complete(current.id, current.session));
      await untilBlockedBy(pool, client);
      await client.query('COMMIT');
      expect(await outcome).toBe(expected(current));
    } finally {
      client.release(true);
    }
    expect(await codesOf(current)).toEqual([]);
    expect(await isStored(current)).toBe(true);
  });

  // As when the login had ended just before: the session goes on, with a new cookie.
  it('waits for a login of the same user in progress, and gives a code', async () => {
    const current = await scene();
    const login = await loginUntilWaitedFor(sso, pool, {
      userId: current.session.userId,
      previous: current.cookieValue,
    });
    const completed = flow.complete(current.id, current.session);
    const [url] = await Promise.all([completed, login.done]);
    expect(url).toContain('code=');
    expect(await codesOf(current)).toMatchObject([
      { sid: current.session.sid, auth_time_ms: current.session.authTimeMs },
    ]);
  });

  it.each(RACES)('leaves no code behind after %s', async (_, change) => {
    for (let round = 0; round < 5; round++) {
      const current = await scene();
      await Promise.all([outcomeOf(flow.complete(current.id, current.session)), change(current)]);
      expect(await codesOf(current)).toEqual([]);
    }
  });
});
