import request from 'supertest';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { addApp, VERIFIER } from '../../test/apps.js';
import { type Account, addAccount, type Browser, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureLogs } from '../../test/logs.js';
import { postToken } from '../../test/token-client.js';
import { AppsRepository } from '../apps/apps.repository.js';

const demoForm = {
  name: 'Demo',
  type: 'web',
  redirectUris: 'http://localhost:3001/callback',
  postLogoutRedirectUris: 'http://localhost:3001/',
  audience: 'http://localhost:3001/api',
  extraScopes: '',
  refreshEnabled: 'on',
};
const serviceForm = {
  name: 'Worker',
  type: 'service',
  redirectUris: '',
  postLogoutRedirectUris: '',
  audience: 'https://api.example',
  extraScopes: 'jobs:run',
};
const FIELDS = [
  'name',
  'type',
  'redirectUris',
  'postLogoutRedirectUris',
  'audience',
  'extraScopes',
  'refreshEnabled',
];
const UNKNOWN = '00000000-0000-4000-8000-000000000000';

let server: TestServer;
let apps: AppsRepository;
let ada: Account;
let admin: Browser;
beforeAll(async () => {
  server = await startServer();
  apps = server.app.get(AppsRepository);
  ada = await addAccount(server, { isAdmin: true });
  admin = openBrowser(server);
  await login(admin, ada).expect(303);
});
afterAll(() => server.close());
afterEach(() => {
  vi.restoreAllMocks();
});

const clientIdIn = (html: string): string =>
  /id="client-id">([0-9a-f-]{36})</.exec(html)?.[1] ?? expect.unreachable('no client_id');
const secretIn = (html: string): string =>
  /id="client-secret">([\w-]{43})</.exec(html)?.[1] ?? expect.unreachable('no secret');
const post = (path: string, form: object = {}, browser: Browser = admin) =>
  browser.post(path).type('form').send(form);
const create = async (form: object = demoForm) => {
  const { text } = await post('/console/apps', form).expect(201);
  return { id: clientIdIn(text), text };
};
/** The stored settings that the edit form in the page was made from. */
const settingsIn = (html: string): string | undefined =>
  /<input type="hidden" name="settings" value="([^"]*)">/.exec(html)?.[1];
/** Opens the edit form of an app and sends it with these values. */
const edit = async (id: string, form: object) => {
  const { text } = await admin.get(`/console/apps/${id}`).expect(200);
  return post(`/console/apps/${id}`, { ...form, settings: settingsIn(text) });
};
/** As htmx asks. */
const htmx = <T extends request.Test>(test: T): T =>
  test.set('hx-request', 'true').set('accept', '*/*') as T;
const textarea = (html: string, name: string): string | undefined =>
  new RegExp(`<textarea[^>]*name="${name}"[^>]*>([^<]*)</textarea>`).exec(html)?.[1];

describe('access to the console', () => {
  it('is closed to anonymous and to non-admin users', async () => {
    const anonymous = openBrowser(server);
    await anonymous.get('/console/apps').expect(303).expect('location', '/login');
    await post('/console/apps', demoForm, anonymous).expect(401);

    const user = openBrowser(server);
    await login(user, await addAccount(server)).expect(303);
    await user.get('/console/apps').expect(403);
    await post('/console/apps', demoForm, user).expect(403);
  });

  it('refuses a cross-site POST before it looks for a session', async () => {
    await request(server.address)
      .post('/console/apps')
      .set('origin', 'https://evil.example')
      .set('sec-fetch-site', 'cross-site')
      .type('form')
      .send(demoForm)
      .expect(403);
  });
});

describe('the list', () => {
  it('explains what an app is while there is none', async () => {
    await server.pool.query('DELETE FROM apps');
    const { text } = await admin.get('/console/apps').expect(200);
    expect(text).toContain('An app is');
    expect(text).toContain('href="/console/apps/new"');
    expect(text).not.toContain('<table');
  });

  it('lists the apps, and says in words which are disabled', async () => {
    const on = await addApp(server, { name: 'Enabled app' });
    const off = await addApp(server, { name: '<b>Off</b>' });
    await post(`/console/apps/${off.clientId}/disable`).expect(303);
    const { text } = await admin.get('/console/apps').expect(200);
    expect(text).toContain(`href="/console/apps/${on.clientId}"`);
    expect(text).toContain('&lt;b&gt;Off&lt;/b&gt;');
    expect(text).not.toContain('<b>Off');
    expect(text.match(/>Disabled</g)).toHaveLength(1);
  });
});

describe('creating an app', () => {
  it('shows fields for the chosen type without JavaScript', async () => {
    const { text } = await admin.get('/console/apps/new').expect(200);
    expect(text).toContain('method="post" action="/console/apps"');
    for (const name of FIELDS) expect(text).toContain(`name="${name}"`);
    for (const type of ['web', 'public', 'service']) expect(text).toContain(`value="${type}"`);
    for (const id of ['redirectUris', 'postLogoutRedirectUris', 'audience', 'refreshEnabled']) {
      const hint = new RegExp(`id="${id}-hint">([\\s\\S]*?)</(p|span)>`).exec(text)?.[1];
      expect(hint, id).toMatch(/service/i);
    }
  });

  it('creates an app and shows the secret once', async () => {
    const res = await post('/console/apps', demoForm).expect(201);
    const secret = secretIn(res.text);
    const id = clientIdIn(res.text);
    expect(res.text).toContain('will not be shown again');
    expect(res.text.split(secret)).toHaveLength(2);
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.headers['set-cookie']).toBeUndefined();
    expect(res.headers['hx-push-url']).toBe(`/console/apps/${id}`);
    for (const path of [`/console/apps/${id}`, '/console/apps']) {
      expect((await admin.get(path).expect(200)).text).not.toContain(secret);
    }
    expect(await apps.findByClientId(id)).toMatchObject({
      name: 'Demo',
      type: 'web',
      redirectUris: ['http://localhost:3001/callback'],
      postLogoutRedirectUris: ['http://localhost:3001/'],
      audience: 'http://localhost:3001/api',
      refreshEnabled: true,
    });
  });

  it('gives a public app no secret, and says so', async () => {
    const { id, text } = await create({ ...demoForm, type: 'public' });
    expect(text).not.toContain('id="client-secret"');
    expect(text).toContain('has no secret');
    expect(text).toContain('role="status">App created.<');
    expect((await apps.findByClientId(id))?.secretHash).toBeNull();
    const detail = (await admin.get(`/console/apps/${id}`).expect(200)).text;
    expect(detail).toContain('has no secret');
    expect(detail).not.toContain(`/console/apps/${id}/secret`);
  });

  it('shows what a client needs to be configured', async () => {
    const { id } = await create();
    const { text } = await admin.get(`/console/apps/${id}`).expect(200);
    expect(clientIdIn(text)).toBe(id);
    expect(text).toContain(server.url);
    expect(text).toContain('client_secret_basic');
    expect(text).toContain('client_secret_post');
    expect(text).toContain('old secret stops working at once');
  });

  it('keeps what was typed and marks the wrong field', async () => {
    const form = {
      ...demoForm,
      name: 'Typed "name" <x>',
      redirectUris: 'https://one.example/cb\nhttp://not-loopback.example/cb',
    };
    const res = await post('/console/apps', form).expect(400);
    expect(res.text).toContain('value="Typed &quot;name&quot; &lt;x&gt;"');
    expect(textarea(res.text, 'redirectUris')).toBe(form.redirectUris);
    expect(res.text).toMatch(/name="redirectUris"[^>]*aria-invalid="true"/);
    expect(res.text).toMatch(/aria-describedby="redirectUris-error redirectUris-hint"/);
    expect(res.text).toMatch(/id="redirectUris-error"[^>]*>Every URI/);
    expect(res.text).not.toMatch(/name="name"[^>]*aria-invalid/);
    expect(res.text).toMatch(/role="alert"[^>]*autofocus/);
    expect(res.text).toContain('href="#redirectUris"');
    expect(res.text).toContain('The app was not created.');
    expect(res.headers['hx-push-url']).toBe('/console/apps/new');
  });

  it('shows the form again for a body that is not a form', async () => {
    for (const path of ['/console/apps', '/console/users']) {
      for (const body of [JSON.stringify(demoForm), '{"broken']) {
        const res = await admin.post(path).type('application/json').send(body).expect(400);
        expect(res.text).toMatch(/name="name"[^>]*aria-invalid="true"/);
      }
    }
  });

  it('says what a redirect URI can be, next to its field', async () => {
    const { text } = await admin.get('/console/apps/new').expect(200);
    expect(text).toMatch(/<textarea id="redirectUris"[^>]* aria-describedby="redirectUris-hint">/);
    const hint = /<p class="hint" id="redirectUris-hint">([^<]*)<\/p>/.exec(text)?.[1];
    expect(hint).toContain('https, or http on localhost, 127.0.0.1 or [::1]');
    expect(hint).toContain('SPA / native apps may also use a private scheme with a period');
    expect(hint).toContain('any port on 127.0.0.1 and [::1]');
  });

  it('marks a missing type and an empty name', async () => {
    const res = await post('/console/apps', { ...demoForm, type: 'x', name: '' }).expect(400);
    expect(res.text).toContain('id="type-error"');
    expect(res.text).toMatch(/<fieldset[^>]*role="radiogroup"[^>]*aria-invalid="true"/);
    expect((await admin.get('/console/apps/new')).text).not.toMatch(/radiogroup|aria-invalid/);
    expect(res.text).toContain('id="name-error"');
    expect(res.text).not.toMatch(/value="(web|public|service)"[^>]*checked/);
  });

  it('logs who created it, and nothing of the form or the secret', async () => {
    const log = captureLogs();
    const { id, text } = await create();
    expect(log.events()).toEqual([
      { event: 'admin.action', action: 'app.create', clientId: id, adminId: ada.id },
    ]);
    expect(log.lines().join()).not.toContain(secretIn(text));
    expect(log.lines().join()).not.toContain('localhost:3001');
  });
});

describe('changing an app', () => {
  it('saves the edit form, which shows the type and cannot change it', async () => {
    const { id } = await create(serviceForm);
    const page = (await admin.get(`/console/apps/${id}`)).text;
    expect(page).toContain('<input type="hidden" name="type" value="service">');
    expect(page).not.toContain('type="radio"');
    expect(page).toContain(`action="/console/apps/${id}" hx-sync="this:drop"`);
    expect(textarea(page, 'extraScopes')).toBe('jobs:run');
    const log = captureLogs();
    const res = await edit(id, { ...serviceForm, extraScopes: 'jobs:run\njobs:read' });
    expect(res.status).toBe(303);
    expect(res.headers.location).toBe(`/console/apps/${id}?notice=saved`);
    expect(log.events()).toEqual([
      { event: 'admin.action', action: 'app.update', clientId: id, adminId: ada.id },
    ]);
    const saved = (await admin.get(`/console/apps/${id}`)).text;
    expect(textarea(saved, 'extraScopes')).toBe('jobs:run\njobs:read');
    const other = await edit(id, demoForm);
    expect(other.status).toBe(400);
    expect(other.text).toContain('type cannot change');
  });

  it('keeps what was typed when the edit is wrong', async () => {
    const { id } = await create();
    const res = await post(`/console/apps/${id}`, { ...demoForm, audience: 'no uri' }).expect(400);
    expect(res.text).toContain('value="no uri"');
    expect(res.text).toContain('Nothing was saved.');
    expect(res.text).not.toContain('role="status"');
    expect(res.text).toMatch(/name="audience"[^>]*aria-invalid="true"/);
    expect(res.headers['hx-push-url']).toBe(`/console/apps/${id}`);
    expect((await apps.findByClientId(id))?.audience).toBe(demoForm.audience);
  });

  it('a new secret replaces the old one at once', async () => {
    const { id, text } = await create();
    // The code is no good: what differs is whether the app is who it says.
    const token = (secret: string) =>
      postToken(server, {
        grant_type: 'authorization_code',
        code: 'no-such-code',
        redirect_uri: demoForm.redirectUris,
        code_verifier: VERIFIER,
        client_id: id,
        client_secret: secret,
      });
    expect((await token(secretIn(text)).expect(400)).body.error).toBe('invalid_grant');
    const log = captureLogs();
    const res = await post(`/console/apps/${id}/secret`, { confirm: 'yes' }).expect(200);
    expect(res.headers['hx-push-url']).toBe(`/console/apps/${id}`);
    const secret = secretIn(res.text);
    expect(secret).not.toBe(secretIn(text));
    expect(res.text).toContain('will not be shown again');
    expect(log.events()).toEqual([
      { event: 'admin.action', action: 'app.secret', clientId: id, adminId: ada.id },
    ]);
    expect(log.lines().join()).not.toContain(secret);
    expect((await token(secretIn(text)).expect(401)).body.error).toBe('invalid_client');
    expect((await token(secret).expect(400)).body.error).toBe('invalid_grant');
  });

  it('asks before it replaces a secret', async () => {
    const { id } = await create({ ...demoForm, name: 'Kept' });
    const before = await apps.findByClientId(id);
    const log = captureLogs();
    const asked = await post(`/console/apps/${id}/secret`).expect(200);
    expect(asked.text).toContain('Kept');
    expect(asked.text).toContain('name="confirm"');
    expect(asked.text).toContain(`action="/console/apps/${id}/secret" hx-sync="this:drop"`);
    expect(asked.text).not.toContain('id="client-secret"');
    expect(asked.headers['hx-push-url']).toBe(`/console/apps/${id}`);
    expect(await apps.findByClientId(id)).toEqual(before);
    expect(log.events()).toEqual([]);
  });

  it('has no secret to ask about for a public app', async () => {
    const { id } = await create({ ...demoForm, type: 'public' });
    for (const form of [{}, { confirm: 'yes' }]) {
      await post(`/console/apps/${id}/secret`, form).expect(400, /has no secret/);
    }
  });

  it('sends a reload of a posted address to the app, and changes nothing', async () => {
    const { id } = await create();
    const before = await apps.findByClientId(id);
    const log = captureLogs();
    for (const action of ['secret', 'delete']) {
      await admin
        .get(`/console/apps/${id}/${action}`)
        .expect(303)
        .expect('location', `/console/apps/${id}`);
      await admin.get(`/console/apps/${UNKNOWN}/${action}`).expect(404);
    }
    expect(await apps.findByClientId(id)).toEqual(before);
    expect(log.events()).toEqual([]);
  });

  it('disables and enables', async () => {
    const { id } = await create();
    const log = captureLogs();
    for (const [action, disabled] of [
      ['disable', true],
      ['enable', false],
    ] as const) {
      const { headers } = await post(`/console/apps/${id}/${action}`).expect(303);
      expect(headers.location).toBe(`/console/apps/${id}?notice=${action}d`);
      expect((await apps.findByClientId(id))?.disabled).toBe(disabled);
    }
    expect(log.events().map(({ action }) => action)).toEqual(['app.disable', 'app.enable']);
  });

  it.each([
    ['saved', 'Changes saved.'],
    ['enabled', 'App enabled.'],
    ['disabled', 'App disabled.'],
  ])('says what happened after the redirect: %s', async (word, notice) => {
    const { id } = await create();
    const { text } = await admin.get(`/console/apps/${id}?notice=${word}`).expect(200);
    expect(text).toContain(`role="status">${notice}<`);
  });

  it.each(['', '?notice=zzz', '?notice=constructor', '?notice=saved&notice=saved'])(
    'shows no notice for "%s"',
    async query => {
      const { id } = await create();
      const { text } = await admin.get(`/console/apps/${id}${query}`).expect(200);
      expect(text).not.toMatch(/role="status"|zzz|function/);
    },
  );

  it('deletes only after a confirmation page', async () => {
    const { id } = await create({ ...demoForm, name: 'Doomed' });
    const log = captureLogs();
    const asked = await post(`/console/apps/${id}/delete`).expect(200);
    expect(asked.text).toContain('Doomed');
    expect(asked.text).toContain('name="confirm"');
    expect(asked.headers['hx-push-url']).toBe(`/console/apps/${id}`);
    expect(await apps.findByClientId(id)).toBeDefined();
    expect(log.events()).toEqual([]);
    await post(`/console/apps/${id}/delete`, { confirm: 'yes' })
      .expect(303)
      .expect('location', '/console/apps');
    expect(await apps.findByClientId(id)).toBeUndefined();
    expect(log.events()).toEqual([
      { event: 'admin.action', action: 'app.delete', clientId: id, adminId: ada.id },
    ]);
  });

  it.each([UNKNOWN, 'nope', '%00'])('answers 404 for the id %s', async id => {
    await admin.get(`/console/apps/${id}`).expect(404, /App not found/);
    for (const action of ['', '/secret', '/disable', '/enable', '/delete']) {
      await post(`/console/apps/${id}${action}`, demoForm).expect(404);
    }
    await post(`/console/apps/${id}/delete`, { confirm: 'yes' }).expect(404);
  });
});

describe('an app that was changed since its form was opened', () => {
  const mine = { ...demoForm, name: 'Mine <x>', redirectUris: 'https://mine.example/cb' };
  /** The form as one admin opened it, and what another one saved after that. */
  async function changedMeanwhile() {
    const { id } = await create();
    const opened = settingsIn((await admin.get(`/console/apps/${id}`)).text)!;
    expect(opened).toMatch(/^[0-9a-f]{64}$/);
    const theirs = await edit(id, {
      ...demoForm,
      name: 'Theirs',
      redirectUris: 'https://b.example/',
    });
    expect(theirs.status).toBe(303);
    return { id, opened, stored: await apps.findByClientId(id) };
  }

  it('is not overwritten: 409, with what was typed and a link to the current settings', async () => {
    const { id, opened, stored } = await changedMeanwhile();
    const log = captureLogs();
    const res = await post(`/console/apps/${id}`, { ...mine, settings: opened }).expect(409);
    expect(await apps.findByClientId(id)).toEqual(stored);
    expect(log.events()).toEqual([]);
    expect(res.text).toMatch(/role="alert"[^>]*autofocus/);
    expect(res.text).toMatch(/Nothing was saved\.[\s\S]*was changed/);
    expect(res.text).not.toContain('Check these fields');
    expect(res.text).toMatch(
      new RegExp(`class="summary"[\\s\\S]*href="/console/apps/${id}"[\\s\\S]*</div>`),
    );
    expect(res.text).toContain('value="Mine &lt;x&gt;"');
    expect(textarea(res.text, 'redirectUris')).toBe(mine.redirectUris);
    expect(res.text).toMatch(/<h1[^>]*>Theirs</);
    expect(res.headers['hx-push-url']).toBe(`/console/apps/${id}`);
    expect(res.headers['cache-control']).toBe('no-store');
    const swapped = await htmx(post(`/console/apps/${id}`, { ...mine, settings: opened }));
    expect(swapped.text.match(/autofocus/g)).toHaveLength(1);
  });

  it('stays refused until the current settings are opened', async () => {
    const { id, opened, stored } = await changedMeanwhile();
    let settings: string | undefined = opened;
    for (let attempt = 0; attempt < 3; attempt++) {
      const res = await post(`/console/apps/${id}`, { ...mine, settings }).expect(409);
      settings = settingsIn(res.text);
      expect(settings).toBe(opened);
    }
    expect(await apps.findByClientId(id)).toEqual(stored);
    expect((await edit(id, mine)).status).toBe(303);
    expect((await apps.findByClientId(id))?.name).toBe('Mine <x>');
  });

  it('stays refused after an answer about wrong fields', async () => {
    const { id, opened, stored } = await changedMeanwhile();
    const wrong = { ...mine, audience: 'no uri', settings: opened };
    const res = await post(`/console/apps/${id}`, wrong).expect(400);
    expect(settingsIn(res.text)).toBe(opened);
    await post(`/console/apps/${id}`, { ...mine, settings: settingsIn(res.text) }).expect(409);
    expect(await apps.findByClientId(id)).toEqual(stored);
  });

  it.each([
    ['missing', undefined],
    ['empty', ''],
    ['made up', '"><script>'],
  ])('refuses a digest that is %s', async (_, settings) => {
    const { id } = await create();
    const stored = await apps.findByClientId(id);
    const res = await post(`/console/apps/${id}`, { ...mine, settings }).expect(409);
    expect(settingsIn(res.text)).toBe(settings === '"><script>' ? '&quot;&gt;&lt;script&gt;' : '');
    expect(await apps.findByClientId(id)).toEqual(stored);
  });

  it('is saved when only its secret or its state changed', async () => {
    const { id } = await create();
    const opened = settingsIn((await admin.get(`/console/apps/${id}`)).text);
    await post(`/console/apps/${id}/secret`, { confirm: 'yes' }).expect(200);
    await post(`/console/apps/${id}/disable`).expect(303);
    await post(`/console/apps/${id}`, { ...mine, settings: opened }).expect(303);
    expect(await apps.findByClientId(id)).toMatchObject({ name: 'Mine <x>', disabled: true });
  });
});

describe('with htmx', () => {
  it('serves htmx and configures it so that no page is kept in the browser', async () => {
    const script = await request(server.address).get('/assets/htmx.min.js').expect(200);
    expect(script.headers['content-type']).toContain('javascript');
    const { text } = await admin.get('/console/apps').expect(200);
    expect(text).toContain('<script src="/assets/htmx.min.js" defer></script>');
    const content = /<meta name="htmx-config" content='([^']*)'>/.exec(text)?.[1];
    expect(JSON.parse(content!)).toMatchObject({
      historyCacheSize: 0,
      refreshOnHistoryMiss: true,
      allowEval: false,
      allowScriptTags: false,
      includeIndicatorStyles: false,
      attributesToSettle: [],
    });
    // Inside the body and not on it: a login page that replaces its content is a plain form.
    expect(text).toMatch(/<body>\s*<div class="console" hx-boost="true">/);
  });

  it('gets pages for errors, and keeps the address after a failed POST', async () => {
    const missing = await htmx(admin.get(`/console/apps/${UNKNOWN}`)).expect(404);
    expect(missing.text).toContain('App not found');
    expect(missing.headers['hx-push-url']).toBeUndefined();

    const anonymous = openBrowser(server);
    const out = await htmx(post('/console/apps', demoForm, anonymous)).expect(401);
    expect(out.text).toContain('You are signed out');
    expect(out.text).toContain('href="/login"');
    expect(out.headers['hx-push-url']).toBe('false');

    const user = openBrowser(server);
    await login(user, await addAccount(server)).expect(303);
    await htmx(user.get('/console/apps')).expect(403, /Request refused/);

    const large = { ...demoForm, name: 'x'.repeat(11_000) };
    const res = await htmx(post('/console/apps', large)).expect(413, /Request too large/);
    expect(res.headers['hx-push-url']).toBe('false');
  });

  it('moves the focus on a page that htmx swaps in, and not on a full load', async () => {
    const full = await admin.get('/console/apps').expect(200);
    expect(full.text).not.toContain('autofocus');
    const swapped = await htmx(admin.get('/console/apps')).expect(200);
    expect(swapped.text).toMatch(/<h1 tabindex="-1" autofocus>/);
    const signIn = await htmx(openBrowser(server).get('/login')).expect(200);
    expect(signIn.text).toContain('autofocus');
  });
});

describe('the pages', () => {
  it('has no inline script or style in any console page', async () => {
    const { id, text } = await create();
    const pages = [
      text,
      (await admin.get('/console/apps')).text,
      (await admin.get('/console/apps/new')).text,
      (await admin.get(`/console/apps/${id}`)).text,
      (await post('/console/apps', {})).text,
      (await post(`/console/apps/${id}`, demoForm).expect(409)).text,
      (await post(`/console/apps/${id}/delete`)).text,
    ];
    for (const page of pages) {
      expect(page).not.toMatch(/<style|\sstyle=|<script(?![^>]*\ssrc=)|\son[a-z]+=/i);
      expect(page).not.toMatch(/(src|href)="(https?:)?\/\//);
    }
  });
});
