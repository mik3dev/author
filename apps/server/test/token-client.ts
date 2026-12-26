import { randomUUID } from 'node:crypto';
import request from 'supertest';
import type { AppInput } from '../src/apps/app-input.js';
import type { AppRecord } from '../src/apps/apps.repository.js';
import { AppsService } from '../src/apps/apps.service.js';
import { type SsoSession, SsoService } from '../src/sso/sso.service.js';
import { type CodeGrant, CodeStore } from '../src/tokens/code-store.js';
import { UsersRepository } from '../src/users/users.repository.js';
import { appInput, CALLBACK, CHALLENGE, type ParamChanges, toParams, VERIFIER } from './apps.js';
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
  const { app, secret } = await nest.get(AppsService).create(input);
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

/** `POST /token` as an app does. From its own address each time: the limit is per address. */
export function postToken(
  { url }: Pick<TestServer, 'url'>,
  params: ParamChanges,
  headers: Record<string, string> = {},
) {
  const n = ++addresses;
  // Not by name: among many parallel lookups of `localhost`, macOS now and then takes 5 seconds.
  return request(url.replace('//localhost:', '//127.0.0.1:'))
    .post('/token')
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
  server: Pick<TestServer, 'url'>,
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
