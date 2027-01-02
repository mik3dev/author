import { randomUUID } from 'node:crypto';
import request from 'supertest';
import type { AppInput } from '../src/apps/app-input.js';
import type { AppRecord } from '../src/apps/apps.repository.js';
import { AppsService } from '../src/apps/apps.service.js';
import { type SsoSession, SsoService } from '../src/sso/sso.service.js';
import { type CodeGrant, CodeStore } from '../src/tokens/code-store.js';
import { UsersRepository } from '../src/users/users.repository.js';
import {
  ACTOR,
  appInput,
  CALLBACK,
  CHALLENGE,
  type ParamChanges,
  toParams,
  VERIFIER,
} from './apps.js';
import type { TestServer } from './harness.js';

/** An app with a signed-in user, and what a code for both stands for. */
export interface Scene {
  app: AppRecord;
  input: AppInput;
  secret: string | undefined;
  session: SsoSession;
  cookieValue: string;
  grant: CodeGrant;
}

export async function newScene(
  { app: nest }: Pick<TestServer, 'app'>,
  appChanges: Partial<AppInput> = {},
  grantChanges: Partial<CodeGrant> = {},
): Promise<Scene> {
  const input = appInput(appChanges);
  const { app, secret } = await nest.get(AppsService).create(input, ACTOR);
  const user = await nest.get(UsersRepository).create({
    email: `${randomUUID()}@example.com`,
    name: 'Ada',
    passwordHash: 'hash',
    isAdmin: false,
    mustChangePassword: false,
  });
  if (user === 'duplicate') throw new Error('duplicate');
  const { session, cookieValue } = await nest
    .get(SsoService)
    .start(user.id, { passwordHash: 'hash' });
  const grant: CodeGrant = {
    clientId: app.clientId,
    redirectUri: input.redirectUris[0] ?? CALLBACK,
    codeChallenge: CHALLENGE,
    scope: ['openid', 'profile'],
    audience: app.audience,
    userId: user.id,
    sid: session.sid,
    authTimeMs: session.authTimeMs,
    amr: session.amr,
    ...grantChanges,
  };
  return { app, input, secret, session, cookieValue, grant };
}

export const newCode = ({ app }: Pick<TestServer, 'app'>, { grant }: Scene): Promise<string> =>
  app.get(CodeStore).create(grant);

let addresses = 0;

/** `POST /token` as an app does, or to another path. From its own address: the limit is per address. */
export function postToken(
  { address }: Pick<TestServer, 'address'>,
  params: ParamChanges,
  headers: Record<string, string> = {},
  path = '/token',
) {
  const n = ++addresses;
  return request(address)
    .post(path)
    .set({ 'x-forwarded-for': `10.2.${n >> 8}.${n & 255}`, ...headers })
    .type('form')
    .send(toParams(params).toString());
}

/** A valid exchange of the code, with the secret in the body. */
export const exchangeParams = (
  { app, secret, grant }: Scene,
  code: string,
  changes: ParamChanges = {},
): ParamChanges => ({
  grant_type: 'authorization_code',
  code,
  redirect_uri: grant.redirectUri,
  code_verifier: VERIFIER,
  client_id: app.clientId,
  client_secret: secret ?? null,
  ...changes,
});

export const exchange = (
  server: Pick<TestServer, 'address'>,
  scene: Scene,
  code: string,
  changes?: ParamChanges,
) => postToken(server, exchangeParams(scene, code, changes));

/** Reads a token without checking it. */
export const partsOf = (token: string): { header: unknown; claims: Record<string, unknown> } => {
  const [header, claims] = token
    .split('.')
    .slice(0, 2)
    .map(part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')));
  return { header, claims };
};

/** What an app gets for a new code: the first tokens of a family. */
export async function firstTokens(
  server: Pick<TestServer, 'app' | 'address'>,
  scene: Scene,
): Promise<{ access_token: string; refresh_token: string }> {
  return (await exchange(server, scene, await newCode(server, scene)).expect(200)).body;
}

/** A refresh by the app of the scene, with the secret in the body. */
export const refresh = (
  server: Pick<TestServer, 'address'>,
  { app, secret }: Pick<Scene, 'app' | 'secret'>,
  token: string,
  changes: ParamChanges = {},
) =>
  postToken(server, {
    grant_type: 'refresh_token',
    refresh_token: token,
    client_id: app.clientId,
    client_secret: secret ?? null,
    ...changes,
  });

/** A revocation by the app of the scene, with the secret in the body. */
export const revoke = (
  server: Pick<TestServer, 'address'>,
  { app, secret }: Pick<Scene, 'app' | 'secret'>,
  token: string,
  changes: ParamChanges = {},
) =>
  postToken(
    server,
    { token, client_id: app.clientId, client_secret: secret ?? null, ...changes },
    {},
    '/revoke',
  );

/** How many refresh families the user has, and how many of them are revoked. */
export async function refreshFamiliesOf(
  { pool }: Pick<TestServer, 'pool'>,
  { grant }: Scene,
): Promise<{ all: number; revoked: number }> {
  const { rows } = await pool.query(
    `SELECT count(DISTINCT t.family_id)::int AS all, count(DISTINCT r.family_id)::int AS revoked
       FROM refresh_tokens t LEFT JOIN revoked_families r USING (family_id) WHERE t.subject = $1`,
    [grant.userId],
  );
  return rows[0];
}

export interface ServiceApp {
  app: AppRecord;
  secret: string;
}

export async function newService(
  { app: nest }: Pick<TestServer, 'app'>,
  changes: Partial<AppInput> = {},
): Promise<ServiceApp> {
  const input = appInput({
    type: 'service',
    redirectUris: [],
    audience: 'https://api.example',
    refreshEnabled: false,
    ...changes,
  });
  const { app, secret } = await nest.get(AppsService).create(input, ACTOR);
  return { app, secret: secret as string };
}

/** A token for the app itself, with the secret in the body. */
export const clientCredentials = (
  server: Pick<TestServer, 'address'>,
  { app, secret }: Pick<Scene, 'app' | 'secret'>,
  changes: ParamChanges = {},
) =>
  postToken(server, {
    grant_type: 'client_credentials',
    client_id: app.clientId,
    client_secret: secret ?? null,
    ...changes,
  });
