import type { INestApplicationContext } from '@nestjs/common';
import type { AppInput } from '../src/apps/app-input.js';
import type { AppRecord } from '../src/apps/apps.repository.js';
import { AppsService, settingsDigest } from '../src/apps/apps.service.js';
import type { Actor } from '../src/audit/audit-event.js';

export const CALLBACK = 'https://app.example/cb';
// The example of RFC 7636, appendix B.
export const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
export const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

/** Who makes the changes that a test makes without the console. Nobody: events have no foreign keys. */
export const ACTOR: Actor = {
  actorId: '00000000-0000-4000-8000-00000000000a',
  sid: '00000000-0000-4000-8000-00000000000b',
};

export const appInput = (changes: Partial<AppInput> = {}): AppInput => ({
  name: 'App',
  type: 'web',
  redirectUris: [CALLBACK],
  postLogoutRedirectUris: [],
  audience: null,
  extraScopes: [],
  refreshEnabled: true,
  ...changes,
});

export async function addApp(
  { app }: { app: Pick<INestApplicationContext, 'get'> },
  changes: Partial<AppInput> = {},
): Promise<AppRecord> {
  return (await app.get(AppsService).create(appInput(changes), ACTOR)).app;
}

/** Saves the edit form of an app, opened right before. */
export const editApp = async (
  service: AppsService,
  id: string,
  input: AppInput,
): Promise<AppRecord> =>
  service.update(id, input, settingsDigest(await service.existing(id)), ACTOR);

/** `null` removes a parameter, an array repeats it. */
export type ParamChanges = Record<string, string | string[] | null>;

export function toParams(params: ParamChanges): URLSearchParams {
  const entries = Object.entries(params).flatMap(([name, value]) =>
    value === null ? [] : [value].flat().map((item): [string, string] => [name, item]),
  );
  return new URLSearchParams(entries);
}

/** A valid authorization request. */
export function authorizeParams(
  { clientId }: Pick<AppRecord, 'clientId'>,
  changes: ParamChanges = {},
): URLSearchParams {
  return toParams({
    client_id: clientId,
    redirect_uri: CALLBACK,
    response_type: 'code',
    scope: 'openid profile',
    state: 'xyz',
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256',
    ...changes,
  });
}

export const authorizeUrl = (app: Pick<AppRecord, 'clientId'>, changes?: ParamChanges): string =>
  `/authorize?${authorizeParams(app, changes).toString()}`;
