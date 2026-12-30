import { afterAll, beforeAll, expect, it } from 'vitest';
import { addAccount, type Browser, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { addApp } from '../../test/apps.js';

let server: TestServer;
let admin: Browser;
beforeAll(async () => {
  server = await startServer();
  const account = await addAccount(server, { isAdmin: true });
  admin = openBrowser(server);
  await login(admin, account).expect(303);
});
afterAll(() => server.close());

it('signs an administrator out from any page of the console, without a question', async () => {
  // Not boosted: htmx would put the answer in this page, with what its head has loaded.
  const form = '<form method="post" action="/logout" hx-boost="false">';
  for (const path of ['/console/apps', '/console/users/new', '/console/keys']) {
    const { text } = await admin.get(path).expect(200);
    expect(text, path).toContain(form);
  }
  const res = await admin.post('/logout').type('form').send({}).expect(200);
  expect(res.text).toContain('You are signed out');
  expect(res.text).toContain('<a href="/login">Sign in</a>');
  expect(res.text).not.toContain('<script');
  await admin.get('/console').expect(303).expect('location', '/login');
});

it('sends the confirmation of a deletion once', async () => {
  const account = await addAccount(server, { isAdmin: true });
  const browser = openBrowser(server);
  await login(browser, account).expect(303);
  const { clientId } = await addApp(server);
  const { text } = await browser.post(`/console/apps/${clientId}/delete`).type('form').send({});
  expect(text).toMatch(/<form [^>]*\/delete" hx-sync="this:drop">/);
});
