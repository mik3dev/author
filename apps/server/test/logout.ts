import request from 'supertest';
import { expect } from 'vitest';
import type { AppInput } from '../src/apps/app-input.js';
import { SsoService } from '../src/sso/sso.service.js';
import { UsersRepository } from '../src/users/users.repository.js';
import type { TestServer } from './harness.js';
import { exchange, newCode, newScene, refreshFamiliesOf, type Scene } from './token-client.js';

/** Where the app takes the user back after a logout. */
export const OUT = 'https://app.example/out';

export type SignedIn = Scene & { hint: string; refreshToken: string };

/** Somebody who signed in to an app that has an address to come back to. */
export async function signInToNotes(
  server: TestServer,
  changes: Partial<AppInput> = {},
): Promise<SignedIn> {
  const scene = await newScene(server, {
    name: 'Notes',
    postLogoutRedirectUris: [OUT],
    ...changes,
  });
  const { body } = await exchange(server, scene, await newCode(server, scene)).expect(200);
  return { ...scene, hint: body.id_token, refreshToken: body.refresh_token };
}

export const browserWith = (server: TestServer, cookieValue?: string) =>
  request
    .agent(server.address)
    .set('accept', 'text/html')
    .set(cookieValue === undefined ? {} : { cookie: `author=${cookieValue}` });

export async function expectSessionOpen(server: TestServer, scene: Scene) {
  expect(await server.app.get(SsoService).find(scene.cookieValue)).toEqual(scene.session);
  expect(await refreshFamiliesOf(server, scene)).toMatchObject({ revoked: 0 });
}

export async function expectSessionEnded(server: TestServer, scene: Scene) {
  const { rows } = await server.pool.query('SELECT FROM sso_sessions WHERE sid = $1', [
    scene.session.sid,
  ]);
  expect(rows).toEqual([]);
  const { all, revoked } = await refreshFamiliesOf(server, scene);
  expect(revoked).toBe(all);
}

export const emailOfUser = async (server: TestServer, { grant }: Scene) =>
  (await server.app.get(UsersRepository).findById(grant.userId))!.email;
