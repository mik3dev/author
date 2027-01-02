import { readFile } from 'node:fs/promises';
import { expect, type Locator, type Page } from '@playwright/test';
import { AUTHOR, DEMO } from './stack.js';

// What a person does on the pages, in the words that the pages use.

const ADA = {
  name: 'Ada Lovelace',
  email: 'ada@example.com',
  password: 'a long throwaway passphrase',
};

export interface Credentials {
  clientId: string;
  clientSecret: string;
}

/** The value next to a term, in a list of the console or of the demo. */
export const valueOf = (page: Page, term: string): Locator =>
  page.locator(`dt:text-is("${term}") + dd`);

export const press = (page: Page, name: string): Promise<void> =>
  page.getByRole('button', { name, exact: true }).click();

export async function signIn(page: Page): Promise<void> {
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
  await page.getByLabel('Email').fill(ADA.email);
  await page.getByLabel('Password').fill(ADA.password);
  await press(page, 'Sign in');
}

/** From /setup to the console of a server that has no apps. */
export async function createAdministrator(page: Page, setupCode: string): Promise<void> {
  await page.goto(`${AUTHOR}/setup`);
  await page.getByLabel('Setup code').fill(setupCode);
  await page.getByLabel('Name').fill(ADA.name);
  await page.getByLabel('Email').fill(ADA.email);
  await page.getByLabel('Password').fill(ADA.password);
  await press(page, 'Create administrator');
  await expect(page.getByRole('status')).toContainText('Administrator created');
  await signIn(page);
  await expect(page.getByRole('heading', { name: 'No apps yet' })).toBeVisible();
}

/** Creates the app in the console with the values that the demo shows, as the demo says. */
export async function registerDemo(page: Page): Promise<Credentials> {
  await page.goto(DEMO);
  const fields = ['Redirect URIs', 'Post-logout redirect URIs', 'API audience'];
  const values = await Promise.all(fields.map(field => valueOf(page, field).innerText()));
  await page.getByRole('link', { name: 'Open “New app” in author’s console' }).click();
  await page.getByLabel('Name', { exact: true }).fill('Demo');
  await page.getByRole('radio', { name: /^Web/ }).check();
  for (const [i, field] of fields.entries()) {
    await page.getByLabel(field, { exact: true }).fill(values[i]!);
  }
  await press(page, 'Create app');
  const secret = page.getByRole('region', { name: 'Client secret' }).getByRole('code');
  return {
    clientId: await valueOf(page, 'client_id').innerText(),
    clientSecret: await secret.innerText(),
  };
}

export async function testLogin(page: Page, app: Credentials): Promise<void> {
  await page.goto(DEMO);
  await page.getByLabel('client_id').fill(app.clientId);
  await page.getByLabel('client_secret').fill(app.clientSecret);
  await press(page, 'Test login');
}

/** Back in the demo, which knows who signed in. */
export async function expectSignedIn(page: Page): Promise<void> {
  await expect(page.getByRole('heading', { name: `Hello, ${ADA.name}` })).toBeVisible();
  await expect(page).toHaveURL(`${DEMO}/`);
}

/** What the console and one's own activity say about a login to the demo. */
export async function expectAudited(page: Page): Promise<void> {
  await page.goto(`${AUTHOR}/console`);
  await page.getByRole('link', { name: 'Audit', exact: true }).click();
  const event = (action: string): Locator =>
    page.getByRole('row').filter({ has: page.getByText(action, { exact: true }) });
  await expect(event('login.succeeded').first()).toContainText('Signed in');
  await expect(event('app.create')).toContainText('Created an app');
  await expect(event('app.create')).toContainText('Demo');
  await expect(event('app.sign-in').first()).toContainText('Signed in to an app');
  await expect(event('app.sign-in').first()).toContainText(ADA.name);

  const started = page.waitForEvent('download');
  await press(page, 'Export CSV');
  const download = await started;
  expect(download.suggestedFilename()).toMatch(/^author-audit-[\d-]+\.csv$/);
  expect(await readFile(await download.path(), 'utf8')).toMatch(/,app\.create,ok,.*,Demo,/);

  await page.getByRole('link', { name: 'My activity' }).click();
  await expect(page.getByRole('heading', { name: 'Your activity' })).toBeVisible();
  await expect(page.getByRole('cell', { name: 'Signed in to Demo' }).first()).toBeVisible();
}
