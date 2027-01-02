import { createHash, randomUUID } from 'node:crypto';
import { Logger } from '@nestjs/common';
import request, { type Response } from 'supertest';
import { afterAll, beforeAll, expect, it, vi } from 'vitest';
import { authorizeUrl, CALLBACK, VERIFIER } from '../../test/apps.js';
import { eventsIn } from '../../test/audit.js';
import { type Browser, openBrowser, unescapeHtml } from '../../test/browser.js';
import { parseCsv } from '../../test/csv.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { AuditLog } from './audit-log.js';

const LEVELS = ['log', 'warn', 'error', 'debug', 'verbose', 'fatal'] as const;

let server: TestServer;
/** Every argument of every log call since the server listens. */
const logged: string[] = [];
beforeAll(async () => {
  server = await startServer();
  for (const level of LEVELS) {
    vi.spyOn(Logger.prototype, level).mockImplementation((...args: unknown[]) => {
      logged.push(...args.map(String));
    });
  }
});
afterAll(async () => {
  vi.restoreAllMocks();
  await server.close();
});

/** The secrets that went by, by what they are. Read from what was sent and answered. */
const secrets = new Map<string, Set<string>>();
const note = (kind: string, value: unknown): void => {
  if (typeof value !== 'string' || value === '') return;
  secrets.set(kind, (secrets.get(kind) ?? new Set()).add(value));
};

const SENT = ['email', 'password', 'code', 'client_secret', 'refresh_token', 'code_verifier'];
const TOKENS = ['access_token', 'refresh_token', 'id_token'];

function noteSent(path: string, form: Record<string, string>): void {
  for (const name of SENT) {
    note(path === '/setup' && name === 'code' ? 'setup code' : name, form[name]);
  }
}

function noteAnswer({ headers, body, text }: Response): void {
  for (const cookie of (headers['set-cookie'] as unknown as string[] | undefined) ?? []) {
    note('cookie', /^author=([^;]*)/.exec(cookie)?.[1]);
  }
  for (const name of TOKENS) note(name, (body as Record<string, unknown>)[name]);
  const { searchParams } = new URL(headers.location ?? '', server.url);
  for (const name of ['code', 'request']) note(name, searchParams.get(name));
  // The pages that show one, only once.
  for (const [, id, value] of text.matchAll(/id="(client-secret|temporary-password)">([^<]*)</g)) {
    note(id!, unescapeHtml(value!));
  }
}

async function get(browser: Browser, path: string, status: number): Promise<Response> {
  const answer = await browser.get(path).expect(status);
  noteAnswer(answer);
  return answer;
}

async function post(
  from: Browser,
  path: string,
  form: Record<string, string>,
  status: number,
): Promise<Response> {
  noteSent(path, form);
  const answer = await from.post(path).type('form').send(form).expect(status);
  noteAnswer(answer);
  return answer;
}

/** The one of this kind that came last. */
const latest = (kind: string): string => [...(secrets.get(kind) ?? [])].at(-1)!;
/** With what an address, JSON or HTML would write in another way. */
const newPassword = (): string => `a "long" & new ~ passphrase ${randomUUID()}`;
const newEmail = (name: string): string => `${name}+${randomUUID()}@Example.com`;

/** How a secret could be written: as it is, its SHA-256, and both in the encodings of the code. */
function formsOf(secret: string): string[] {
  const values = [secret, secret.toLowerCase()]; // emails are stored in lower case
  const encodings = (bytes: Buffer): string[] => [
    bytes.toString('hex'),
    bytes.toString('base64').replace(/=+$/, ''),
    bytes.toString('base64url'),
  ];
  return values.flatMap(value => [
    value,
    JSON.stringify(value).slice(1, -1),
    encodeURIComponent(value),
    new URLSearchParams([['', value]]).toString().slice(1),
    ...encodings(Buffer.from(value)),
    ...encodings(createHash('sha256').update(value).digest()),
  ]);
}

/** Which kinds of secret the texts hold, and where. */
function leaksIn(texts: string[]): { kind: string; text: string }[] {
  const all = [...secrets].map(([kind, values]) => ({
    kind,
    forms: [...values].flatMap(formsOf).map(form => form.toLowerCase()),
  }));
  return texts.flatMap(text => {
    const lower = text.toLowerCase();
    return all
      .filter(({ forms }) => forms.some(form => lower.includes(form)))
      .map(({ kind }) => ({ kind, text }));
  });
}

/** Everything that a person and an app do, through HTTP. Returns the files that were exported. */
async function walkthrough(): Promise<string[]> {
  const [ada, grace, stranger] = [openBrowser(server), openBrowser(server), openBrowser(server)];
  const admin = { email: newEmail('Ada'), password: newPassword() };
  await post(ada, '/setup', { ...admin, name: 'Ada', code: server.setupCode! }, 303);
  await post(ada, '/login', admin, 303);
  // Somebody types the password where the email goes, and somebody else guesses.
  await post(stranger, '/login', { email: admin.password, password: newPassword() }, 401);
  await post(stranger, '/login', { email: admin.email, password: newPassword() }, 401);

  const email = newEmail('Grace');
  await post(ada, '/console/users', { name: 'Grace', email }, 201);
  const { rows } = await server.pool.query<{ id: string }>(
    `SELECT id FROM users WHERE name = 'Grace'`,
  );
  await post(ada, `/console/users/${rows[0]!.id}/reset-password`, { confirm: 'yes' }, 200);
  await post(grace, '/login', { email, password: latest('temporary-password') }, 303);
  await post(grace, '/login/password', { password: newPassword() }, 303);

  const settings = { redirectUris: CALLBACK, postLogoutRedirectUris: '', audience: '' };
  const created = { name: 'Notes', type: 'web', extraScopes: '', refreshEnabled: 'on' };
  await post(ada, '/console/apps', { ...created, ...settings }, 201);
  const { rows: apps } = await server.pool.query<{ id: string }>(
    'SELECT client_id AS id FROM apps',
  );
  const clientId = apps[0]!.id;
  await post(ada, `/console/apps/${clientId}/secret`, { confirm: 'yes' }, 200);

  const begun = await get(
    grace,
    authorizeUrl({ clientId }, { scope: 'openid profile email' }),
    303,
  );
  await get(grace, begun.headers.location!, 303);
  const app = request.agent(server.address); // no browser: it asks /token
  const client = { client_id: clientId, client_secret: latest('client-secret') };
  const exchange = {
    ...{ ...client, grant_type: 'authorization_code', code: latest('code') },
    ...{ redirect_uri: CALLBACK, code_verifier: VERIFIER },
  };
  await post(app, '/token', exchange, 200);
  const refresh = {
    ...client,
    grant_type: 'refresh_token',
    refresh_token: latest('refresh_token'),
  };
  await post(app, '/token', refresh, 200);
  await post(app, '/token', refresh, 400); // it was used
  await post(app, '/token', exchange, 400); // and so was the code

  const filters = { user: '', app: '', action: '', from: '', to: '' };
  const files = [
    await post(ada, '/console/audit/export', filters, 200),
    await post(grace, '/account/activity/export', {}, 200),
  ];
  const hint = new URLSearchParams({ id_token_hint: latest('id_token') }).toString();
  await get(grace, `/end-session?${hint}`, 200);
  await post(ada, '/logout', {}, 200);
  await server.app.get(AuditLog).settled();
  return files.map(({ text }) => text);
}

it('no event, log line or exported file holds a secret or an email', async () => {
  const files = await walkthrough();

  // Each step left its event, and each kind of secret was there to be found.
  const events = await eventsIn(server.pool);
  expect(events.map(({ action, reason }) => reason ?? action).sort()).toEqual(
    [
      ...['setup.completed', 'login.succeeded', 'unknown_user', 'wrong_password'],
      ...['user.create', 'user.reset-password'],
      ...['login.succeeded', 'password.changed', 'login.succeeded'],
      ...['app.create', 'app.secret', 'app.sign-in', 'reused', 'replayed'],
      ...['audit.exported', 'audit.exported', 'logout', 'logout'],
    ].sort(),
  );
  const counts = Object.fromEntries([...secrets].map(([kind, { size }]) => [kind, size]));
  expect(counts).toEqual({
    ...{ 'setup code': 1, email: 3, password: 5, 'temporary-password': 2, cookie: 3 },
    ...{ 'client-secret': 2, client_secret: 1, request: 1, code: 1, code_verifier: 1 },
    ...{ access_token: 2, refresh_token: 2, id_token: 1 },
  });

  const lines = [...server.startLines, ...logged];
  expect(lines.filter(line => line.startsWith('{'))).toHaveLength(events.length);
  const rows = await server.pool.query<{ text: string }>(
    'SELECT row_to_json(e)::text AS text FROM audit_events e',
  );
  expect(leaksIn(rows.rows.map(({ text }) => text))).toEqual([]);
  const cells = files.flatMap(file => parseCsv(file).flatMap(row => Object.values(row)));
  expect(cells).toContain('app.create');
  expect(leaksIn(cells)).toEqual([]);
  // The one exception, which also shows that a secret in a line is found.
  const setupLine = `Setup code: ${server.setupCode}`;
  expect(leaksIn(lines)).toEqual([{ kind: 'setup code', text: setupLine }]);
});
