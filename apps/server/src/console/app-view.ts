import type { AppInput, AppInputErrors } from '../apps/app-input.js';
import type { AppRecord } from '../apps/apps.repository.js';
import { settingsDigest } from '../apps/apps.service.js';
import { formField } from '../http/params.js';
import type { AppType } from '../oauth/client.js';

/** What the inputs of the app form hold. */
export type FormValues = Record<Exclude<keyof AppInput, 'refreshEnabled'>, string> & {
  refreshEnabled: boolean;
  /**
   * The digest of the stored settings that an edit was made from. It goes with the values: a form
   * that is shown again still needs the one of when it was opened, or it would undo what was changed
   * since then.
   */
  settings: string;
};

export const TYPES: Record<AppType, { label: string; hint: string }> = {
  web: { label: 'Web', hint: 'Signs people in, and has a server that can keep a secret.' },
  public: { label: 'SPA / native', hint: 'Signs people in, and cannot keep a secret.' },
  service: { label: 'Service', hint: 'Signs nobody in: it calls an API on its own.' },
};

export const LABELS: Record<keyof AppInput, string> = {
  name: 'Name',
  type: 'Type',
  redirectUris: 'Redirect URIs',
  postLogoutRedirectUris: 'Post-logout redirect URIs',
  audience: 'API audience',
  extraScopes: 'Extra scopes',
  refreshEnabled: 'Issue refresh tokens',
};

export const EMPTY_FORM: FormValues = {
  name: '',
  type: 'web',
  redirectUris: '',
  postLogoutRedirectUris: '',
  audience: '',
  extraScopes: '',
  refreshEnabled: true,
  settings: '',
};

export const formOf = (app: AppRecord): FormValues => ({
  name: app.name,
  type: app.type,
  redirectUris: app.redirectUris.join('\n'),
  postLogoutRedirectUris: app.postLogoutRedirectUris.join('\n'),
  audience: app.audience ?? '',
  extraScopes: app.extraScopes.join('\n'),
  refreshEnabled: app.refreshEnabled,
  settings: settingsDigest(app),
});

/** The stored settings in words, for who may not change them. Without the type, which the page has above. */
export function settingsView(app: AppRecord) {
  const settings: Record<Exclude<keyof AppInput, 'type'>, string | readonly string[]> = {
    name: app.name,
    redirectUris: app.redirectUris,
    postLogoutRedirectUris: app.postLogoutRedirectUris,
    audience: app.audience === null ? [] : [app.audience],
    extraScopes: app.extraScopes,
    refreshEnabled: app.refreshEnabled ? 'Yes' : 'No',
  };
  return (Object.keys(settings) as (keyof typeof settings)[]).map(field => {
    const value = settings[field];
    const label = LABELS[field];
    return typeof value === 'string' ? { label, text: value } : { label, values: value };
  });
}

/** What was typed, to put it back in a form that was refused. */
export function typedValues(body: object): FormValues {
  const typed = (name: keyof FormValues): string => formField(body, name) ?? '';
  return {
    name: typed('name'),
    type: typed('type'),
    redirectUris: typed('redirectUris'),
    postLogoutRedirectUris: typed('postLogoutRedirectUris'),
    audience: typed('audience'),
    extraScopes: typed('extraScopes'),
    refreshEnabled: typed('refreshEnabled') === 'on',
    settings: typed('settings'),
  };
}

export const typeChoices = (selected: string) =>
  Object.entries(TYPES).map(([value, texts]) => ({
    value,
    ...texts,
    checked: value === selected,
  }));

/** The wrong fields, for the summary above the form. */
export const problemsOf = (errors: AppInputErrors) =>
  (Object.keys(errors) as (keyof AppInput)[]).map(field => ({ field, label: LABELS[field] }));

export const appView = ({ clientId, name, type, disabled }: AppRecord) => ({
  clientId,
  name,
  disabled,
  typeLabel: TYPES[type].label,
  public: type === 'public',
});
