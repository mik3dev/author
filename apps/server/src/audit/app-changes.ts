import { isDeepStrictEqual } from 'node:util';
import type { AppInput } from '../apps/app-input.js';
import type { AppRecord } from '../apps/apps.repository.js';

export type AppChanges = Partial<Record<keyof AppInput, { before?: unknown; after?: unknown }>>;

// By name, so that the hash of the secret never gets in. A new field of the form does not compile
// until it is here.
const FIELDS = Object.keys({
  name: true,
  type: true,
  redirectUris: true,
  postLogoutRedirectUris: true,
  audience: true,
  extraScopes: true,
  refreshEnabled: true,
} satisfies Record<keyof AppInput, true>) as (keyof AppInput)[];

/** The fields that differ. Without `before` the app is new, without `after` it is deleted. */
export function changesOf(before: AppRecord | undefined, after: AppRecord | undefined): AppChanges {
  const differing = FIELDS.filter(field => !isDeepStrictEqual(before?.[field], after?.[field]));
  return Object.fromEntries(
    differing.map(field => [
      field,
      {
        ...(before && { before: before[field] }),
        ...(after && { after: after[field] }),
      },
    ]),
  );
}
