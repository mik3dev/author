import type { INestApplicationContext } from '@nestjs/common';
import type { AppInput } from '../src/apps/app-input.js';
import type { AppRecord } from '../src/apps/apps.repository.js';
import { AppsService } from '../src/apps/apps.service.js';

export const CALLBACK = 'https://app.example/cb';
// The example of RFC 7636, appendix B.
export const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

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
  return (await app.get(AppsService).create(appInput(changes))).app;
}

export type ParamChanges = Record<string, string | string[] | null>;

/** A valid authorization request. `null` removes a parameter, an array repeats it. */
export function authorizeParams(
  { clientId }: Pick<AppRecord, 'clientId'>,
  changes: ParamChanges = {},
): URLSearchParams {
  const params: ParamChanges = {
    client_id: clientId,
    redirect_uri: CALLBACK,
    response_type: 'code',
    scope: 'openid profile',
    state: 'xyz',
    code_challenge: CHALLENGE,
    code_challenge_method: 'S256',
    ...changes,
  };
  const entries = Object.entries(params).flatMap(([name, value]) =>
    value === null ? [] : [value].flat().map((item): [string, string] => [name, item]),
  );
  return new URLSearchParams(entries);
}

export const authorizeUrl = (app: Pick<AppRecord, 'clientId'>, changes?: ParamChanges): string =>
  `/authorize?${authorizeParams(app, changes).toString()}`;
