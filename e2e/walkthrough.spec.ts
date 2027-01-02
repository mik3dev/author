import { expect } from '@playwright/test';
import { AUTHOR, test } from './stack.js';
import {
  createAdministrator,
  expectAudited,
  expectSignedIn,
  press,
  registerDemo,
  signIn,
  testLogin,
  valueOf,
} from './steps.js';

test('from nothing to a working login', async ({ page, setupCode }) => {
  await createAdministrator(page, setupCode);
  const app = await registerDemo(page);
  await testLogin(page, app); // asks for nothing: the console has signed this browser in
  await expectSignedIn(page);

  await press(page, 'Call API');
  await expect(valueOf(page, 'Status')).toHaveText('200');

  const accessToken = page
    .locator('section')
    .filter({ has: page.getByRole('heading', { name: 'Access token' }) });
  const before = await accessToken.innerText();
  await press(page, 'Refresh token');
  await expect(page.getByRole('status')).toContainText('Refreshed at');
  expect(await accessToken.innerText()).not.toBe(before);
  await press(page, 'Call API');
  await expect(valueOf(page, 'Status')).toHaveText('200');

  const endSession = page.waitForRequest(request =>
    request.url().startsWith(`${AUTHOR}/end-session?`),
  );
  await press(page, 'Log out');
  await endSession;
  await expect(page.getByRole('heading', { name: 'Test a login' })).toBeVisible();
  await expect(page.getByRole('status')).toHaveText('You are logged out.');

  // author has ended its session too: it asks for the password again.
  await testLogin(page, app);
  await expect(page.getByText('to continue to Demo')).toBeVisible();
  await signIn(page);
  await expectSignedIn(page);
  await expectAudited(page);
});

test('everything survives down and up', async ({ page, context, compose, setupCode }) => {
  test.setTimeout(120_000); // starts the stack a second time
  await createAdministrator(page, setupCode);
  const app = await registerDemo(page);

  await compose('down'); // without -v: the volumes stay
  await compose('up', '--wait');

  await page.goto(`${AUTHOR}/console`); // the session is still good
  await expect(page.getByRole('row', { name: app.clientId })).toContainText('Demo');

  await context.clearCookies();
  await testLogin(page, app);
  await signIn(page);
  await expectSignedIn(page);
});

test('the console says so when the server gives no answer', async ({
  page,
  compose,
  setupCode,
}) => {
  test.setTimeout(120_000); // starts the stack a second time
  await createAdministrator(page, setupCode);
  const message = page.getByRole('alert');

  await compose('stop', 'author'); // the connection is refused
  await page.getByRole('link', { name: 'Keys' }).click();
  await expect(message).toContainText('may or may not have been made');
  await expect(message).toContainText('from the menu and check');

  await compose('up', '--wait');
  await page.getByRole('link', { name: 'Keys' }).click();
  await expect(page.getByRole('heading', { name: 'Signing keys' })).toBeVisible();
  await expect(message).toBeEmpty();

  // htmx would wait for ever without a limit of the page.
  expect(await page.evaluate('htmx.config.timeout')).toBe(30_000);
  await compose('pause', 'author'); // the connection is taken, and nothing comes back
  await page.evaluate('htmx.config.timeout = 1000'); // so that the test does not wait that long
  await page.getByRole('link', { name: 'Users' }).click();
  await expect(message).toContainText('may or may not have been made');
  await compose('unpause', 'author');
});

test('the audit page never searches without a date that is wrong', async ({ page, setupCode }) => {
  await createAdministrator(page, setupCode);
  await page.goto(`${AUTHOR}/console/audit`);
  const searches: string[] = [];
  page.on('request', request => searches.push(new URL(request.url()).search));
  const from = page.getByLabel('From (UTC)');
  await from.pressSequentially('02302027'); // a browser has no value for it
  await press(page, 'Filter');
  await from.fill('2027-01-31');
  await press(page, 'Filter');
  await expect(page).toHaveURL(/from=2027-01-31/);
  expect(searches.filter(search => search.includes('from='))).toEqual([
    '?user=&app=&action=&from=2027-01-31&to=',
  ]);

  await page.goto(`${AUTHOR}/console/audit?from=2027-02-30`);
  await press(page, 'Filter');
  await expect(page).toHaveURL(/user=&app=&action=&from=2027-02-30/);
  await expect(page.getByText('Nothing was searched.')).toBeVisible();
  await expect(from).toHaveValue('2027-02-30');
});

test.describe('without JavaScript', () => {
  test.use({ javaScriptEnabled: false });

  test('setup, the console and a login work', async ({ page, setupCode }) => {
    await createAdministrator(page, setupCode);
    const app = await registerDemo(page);
    await page.goto(`${AUTHOR}/console`);
    await press(page, 'Sign out');
    await expect(page.getByRole('heading', { name: 'You are signed out' })).toBeVisible();
    await testLogin(page, app);
    await expect(page.getByText('to continue to Demo')).toBeVisible();

    // The page after the form goes on by itself, also without JavaScript. That one time the browser
    // gets a 204, which makes it stay, to see that the link works too.
    let wentOn = false;
    await page.route(
      url => url.pathname === '/login' && url.searchParams.has('request'),
      async route => {
        await route.fulfill({ status: 204 });
        wentOn = true;
      },
      { times: 1 },
    );
    await signIn(page);
    await expect(page.getByRole('heading', { name: 'You are signed in' })).toBeVisible();
    await expect.poll(() => wentOn, 'the page goes on by itself').toBe(true);
    await page.getByRole('link', { name: 'Continue' }).click();
    await expectSignedIn(page);
    await expectAudited(page);
  });
});
