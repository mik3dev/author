import { formField } from '../http/params.js';
import type { AppType } from '../oauth/client.js';
import { isRegistrableRedirectUri } from '../oauth/redirect-uri.js';
import { OIDC_SCOPES } from '../oauth/scope.js';
import { parseName } from '../users/parse-name.js';

export interface AppInput {
  name: string;
  type: AppType;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  audience: string | null;
  extraScopes: string[];
  refreshEnabled: boolean;
}

export type AppInputErrors = Partial<Record<keyof AppInput, string>>;

type Draft = Omit<AppInput, 'name' | 'type'> & {
  name: string | undefined;
  type: AppType | undefined;
};

const TYPES: readonly AppType[] = ['web', 'public', 'service'];
const MAX_URIS = 20;
const MAX_SCOPES = 50;
const MAX_AUDIENCE_LENGTH = 2000;
// RFC 6749 3.3, and a length.
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]{1,100}$/;
// An absolute URI without a fragment, in the characters of RFC 3986: printable ASCII, no spaces.
const ABSOLUTE_URI = /^[a-z][a-z0-9+.-]*:[a-z0-9._~:/?[\]@!$&'()*+,;=%-]+$/i;
const RESERVED = new Set<string>(OIDC_SCOPES);

/** Whether the value can be the audience of an app. It is compared byte for byte. */
export function isAudience(value: string): boolean {
  return value.length <= MAX_AUDIENCE_LENGTH && ABSOLUTE_URI.test(value) && URL.canParse(value);
}

/** The fields of the app form, checked. The errors never repeat the input. */
export function parseAppInput(
  form: Record<string, unknown>,
): { ok: true; value: AppInput } | { ok: false; errors: AppInputErrors } {
  const draft = readForm(form);
  const { name, type } = draft;
  const errors = { ...lostFields(form, type), ...errorsOf(draft) };
  if (name === undefined || type === undefined || Object.keys(errors).length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, value: { ...draft, name, type } };
}

function readForm(form: Record<string, unknown>): Draft {
  const type = TYPES.find(known => known === formField(form, 'type'));
  // A service app signs nobody in: whatever the form says about that does not count.
  const signsIn = type !== 'service';
  return {
    name: parseName(formField(form, 'name')),
    type,
    redirectUris: signsIn ? listField(form, 'redirectUris') : [],
    postLogoutRedirectUris: signsIn ? listField(form, 'postLogoutRedirectUris') : [],
    audience: formField(form, 'audience')?.trim() || null,
    extraScopes: listField(form, 'extraScopes'),
    // A checkbox: absent when it is not checked.
    refreshEnabled: signsIn && formField(form, 'refreshEnabled') === 'on',
  };
}

/**
 * An error for every field that did not arrive exactly once. An empty one is an answer; a lost one is
 * not, and read as empty it would change the app: without an audience, its tokens are for the issuer.
 */
function lostFields(form: Record<string, unknown>, type: AppType | undefined): AppInputErrors {
  const always = ['audience', 'extraScopes'] as const;
  const uris = ['redirectUris', 'postLogoutRedirectUris'] as const;
  const expected = type === 'service' ? always : [...always, ...uris];
  const lost = expected.filter(name => formField(form, name) === undefined);
  return Object.fromEntries(lost.map(name => [name, 'Send this field once, even if it is empty.']));
}

/** The different entries of a textarea. */
function listField(form: Record<string, unknown>, name: keyof AppInput): string[] {
  return [...new Set(formField(form, name)?.split(/\s+/).filter(Boolean))];
}

function errorsOf(draft: Draft): AppInputErrors {
  const { name, type, redirectUris, postLogoutRedirectUris } = draft;
  const missing = redirectUris.length === 0 && type !== undefined && type !== 'service';
  const problems: AppInputErrors = {
    name: name === undefined ? 'Enter a name of at most 100 characters.' : undefined,
    type: type === undefined ? 'Choose a type.' : undefined,
    redirectUris: missing ? 'Enter at least one redirect URI.' : uriProblem(redirectUris, type),
    postLogoutRedirectUris: uriProblem(postLogoutRedirectUris, type),
    audience: audienceProblem(draft),
    extraScopes: scopeProblem(draft.extraScopes),
  };
  return Object.fromEntries(
    Object.entries(problems).filter(([, problem]) => problem !== undefined),
  );
}

function uriProblem(uris: readonly string[], type: AppType | undefined): string | undefined {
  if (uris.length > MAX_URIS) return `Enter at most ${MAX_URIS} URIs.`;
  if (type === undefined || uris.every(uri => isRegistrableRedirectUri(uri, type))) {
    return undefined;
  }
  const schemes =
    type === 'public'
      ? 'https, http on localhost, 127.0.0.1 or [::1], or a private scheme with a period'
      : 'https, or http on localhost, 127.0.0.1 or [::1]';
  return (
    `Every URI must be complete and use ${schemes}. It cannot have a fragment, a wildcard, ` +
    'or a response parameter such as code or state.'
  );
}

function audienceProblem({ type, audience }: Draft): string | undefined {
  if (audience === null) {
    return type === 'service' ? 'A service app needs an audience.' : undefined;
  }
  return isAudience(audience)
    ? undefined
    : 'Enter an absolute URI without a fragment, such as https://api.example.com.';
}

function scopeProblem(scopes: readonly string[]): string | undefined {
  if (scopes.length > MAX_SCOPES) return `Enter at most ${MAX_SCOPES} scopes.`;
  if (scopes.some(scope => RESERVED.has(scope))) {
    return `Every app has ${OIDC_SCOPES.join(', ')} already: enter only other scopes.`;
  }
  return scopes.every(scope => SCOPE_TOKEN.test(scope))
    ? undefined
    : 'A scope has at most 100 characters: letters, digits and symbols, except " and \\.';
}
