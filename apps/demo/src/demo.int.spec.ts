import { randomUUID } from 'node:crypto';
import { Logger } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
// The real server, with its own test harness and helpers: the demo is a client of what we ship.
import { AppsService } from '../../server/src/apps/apps.service.js';
import { appInput } from '../../server/test/apps.js';
import {
  type Account,
  addAccount,
  type Browser,
  continuation,
  login,
  openBrowser,
} from '../../server/test/browser.js';
import { freePort, startServer, type TestServer } from '../../server/test/harness.js';
import type { DemoConfig } from './config.js';
import { createApp } from './create-app.js';

interface Demo {
  url: string;
  address: string;
  app: NestExpressApplication;
}

let server: TestServer;
let demo: Demo;
let ada: Account;

async function startDemo(changes: Partial<DemoConfig> = {}): Promise<Demo> {
  const port = await freePort();
  const url = `http://localhost:${port}`;
  const app = await createApp(
    {
      port,
      publicUrl: url,
      issuer: server.url,
      // Another address than the issuer, as between containers.
      internalIssuerUrl: server.address,
      insecureHttp: true,
      ...changes,
    },
    { logger: false },
  );
  await app.listen(port);
  return { url, address: `http://127.0.0.1:${port}`, app };
}

beforeAll(async () => {
  server = await startServer();
  demo = await startDemo();
  ada = await addAccount(server);
});
afterAll(async () => {
  await demo.app.close();
  await server.close();
});
afterEach(() => vi.restoreAllMocks());

interface Registered {
  clientId: string;
  secret: string;
}

async function register(type: 'web' | 'public' = 'web'): Promise<Registered> {
  const { app, secret } = await server.app.get(AppsService).create(
    appInput({
      type,
      redirectUris: [`${demo.url}/callback`],
      postLogoutRedirectUris: [`${demo.url}/`],
      audience: `${demo.url}/api`,
    }),
  );
  return { clientId: app.clientId, secret: secret ?? '' };
}

const pathOf = (url: string): string => {
  const { pathname, search } = new URL(url, server.url);
  return pathname + search;
};

/** `POST /login` of the demo: where it sends the browser. */
async function start(browser: Browser, fields: Record<string, string>): Promise<string> {
  const res = await browser.post('/login').type('form').send(fields).expect(303);
  return res.headers.location as string;
}

/** At author, from the authorization request to the address of the demo's callback. */
async function atAuthor(author: Browser, authorizationUrl: string): Promise<string> {
  const authorize = await author.get(pathOf(authorizationUrl)).expect(303);
  const loginPath = authorize.headers.location as string;
  let res = await author.get(loginPath);
  if (res.status === 200) {
    const request = new URL(loginPath, server.url).searchParams.get('request') as string;
    res = await author.get(continuation(await login(author, ada, { request })));
  }
  expect(res.status).toBe(303);
  return res.headers.location as string;
}

async function logIn(browser: Browser, author: Browser, { clientId, secret }: Registered) {
  const authorizationUrl = await start(browser, { client_id: clientId, client_secret: secret });
  const callback = await atAuthor(author, authorizationUrl);
  return { authorizationUrl, callback, res: await browser.get(pathOf(callback)) };
}

const cookieOf = (res: { headers: Record<string, unknown> }): string =>
  [res.headers['set-cookie']].flat().join('\n');

const unescape = (html: string): string =>
  html.replaceAll('&quot;', '"').replaceAll('&#x3D;', '=').replaceAll('&amp;', '&');

describe('the start page', () => {
  it('shows the three values to paste', async () => {
    const { text } = await openBrowser(demo).get('/').expect(200);
    for (const [field, value] of [
      ['Redirect URIs', `${demo.url}/callback`],
      ['Post-logout redirect URIs', `${demo.url}/`],
      ['API audience', `${demo.url}/api`],
    ]) {
      expect(text).toMatch(new RegExp(`<dt>${field}</dt>\\s*<dd><code class="value">${value}<`));
    }
    expect(text).toContain(`href="${server.url}/console/apps/new"`);
    expect(text).toContain('name="client_id"');
    expect(text).toContain('name="client_secret"');
  });

  it('has the headers of a page, with a form that may end at author', async () => {
    const res = await openBrowser(demo).get('/').expect(200);
    const csp = res.headers['content-security-policy'];
    expect(csp).toContain(`form-action 'self' ${server.url};`);
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.headers['referrer-policy']).toBe('same-origin');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-powered-by']).toBeUndefined();
    expect(res.text).not.toContain('<script');
    await openBrowser(demo).get('/assets/app.css').expect(200);
    await openBrowser(demo).get('/healthz').expect(200, { ok: true });
  });

  it('answers an unknown address with a page that leads back', async () => {
    const { text } = await openBrowser(demo).get('/nothing').expect(404);
    expect(text).toContain('<a href="/">');
  });

  it('wants a client ID', async () => {
    const res = await openBrowser(demo).post('/login').type('form').send({}).expect(400);
    expect(res.text).toContain('Enter the client ID');
  });
});

describe('a login', () => {
  it.todo('logs in through a real server and greets by name'); // needs /userinfo

  it('logs in through a real server and shows the decoded tokens', async () => {
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await register();
    const { authorizationUrl, res } = await logIn(browser, author, app);

    const params = new URL(authorizationUrl).searchParams;
    expect(new URL(authorizationUrl).origin).toBe(server.url);
    expect(params.get('scope')).toBe('openid profile email');
    expect(params.get('code_challenge_method')).toBe('S256');
    for (const name of ['code_challenge', 'state', 'nonce']) expect(params.get(name)).toBeTruthy();

    expect(res.status).toBe(303);
    expect(res.headers.location).toBe('/');
    const page = unescape((await browser.get('/').expect(200)).text);
    expect(page).toContain(`Hello, ${ada.id}`);
    expect(page).toContain('"alg": "RS256"');
    expect(page).toContain('"alg": "Ed25519"');
    expect(page).toContain(`"aud": "${app.clientId}"`);
    expect(page).toContain(`"aud": "${demo.url}/api"`);
    expect(page).toContain(`"nonce": "${params.get('nonce')}"`);
    expect(page).toContain('openid profile email');
    expect(page).not.toContain('eyJ'); // no raw token
    expect(page).not.toContain(app.secret);
  });

  it('logs in a public app, with an empty secret', async () => {
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    await logIn(browser, author, await register('public'));
    expect((await browser.get('/')).text).toContain(`Hello, ${ada.id}`);
  });

  it('gives the session a new cookie, and takes none that it did not make', async () => {
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const { clientId, secret } = await register();
    const planted = 'author-demo=planted';
    const first = await browser
      .post('/login')
      .set('cookie', planted)
      .type('form')
      .send({ client_id: clientId, client_secret: secret })
      .expect(303);
    expect(cookieOf(first)).toMatch(/^author-demo=[\w-]{43}; Path=\/; HttpOnly; SameSite=Lax$/);
    const before = cookieOf(first).split(';')[0] as string;
    const callback = await atAuthor(author, first.headers.location as string);
    const done = await browser.get(pathOf(callback)).expect(303);
    const after = cookieOf(done).split(';')[0] as string;
    expect(after).toMatch(/^author-demo=[\w-]{43}$/);
    expect(after).not.toBe(before);
    const old = await openBrowser(demo).get('/').set('cookie', before);
    expect(old.text).not.toContain('Hello,');
  });

  it('marks the cookie Secure when the demo is on https', async () => {
    const secure = await startDemo({ publicUrl: 'https://demo.example' });
    const res = await openBrowser({ url: 'https://demo.example', address: secure.address })
      .post('/login')
      .type('form')
      .send({ client_id: 'x' })
      .expect(303);
    expect(cookieOf(res)).toContain('; Secure');
    await secure.app.close();
  });

  it('can be tested again without a password, and then forgotten', async () => {
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await register();
    const first = await logIn(browser, author, app);
    const again = await start(browser, {});
    const [a, b] = [first.authorizationUrl, again].map(url => new URL(url).searchParams);
    for (const name of ['code_challenge', 'state', 'nonce']) {
      expect(b?.get(name)).not.toBe(a?.get(name));
    }
    // author has a session: it answers at once, without its form.
    const authorize = await author.get(pathOf(again)).expect(303);
    const back = await author.get(authorize.headers.location as string).expect(303);
    await browser.get(pathOf(back.headers.location as string)).expect(303);
    expect((await browser.get('/')).text).toContain(`Hello, ${ada.id}`);

    const reset = await browser.post('/start-over').expect(303);
    expect(reset.headers.location).toBe('/');
    expect(cookieOf(reset)).toContain('author-demo=;');
    const home = (await browser.get('/')).text;
    expect(home).not.toContain('Hello,');
    expect(home).not.toContain(app.clientId);
    await browser.post('/login').type('form').send({}).expect(400);
  });

  it.each(['/login', '/start-over'])('refuses %s from another site', async path => {
    const browser = openBrowser(demo);
    const post = (headers: Record<string, string>) =>
      browser.post(path).set(headers).type('form').send({ client_id: 'x' });
    await post({ origin: server.url }).expect(403);
    await post({ origin: 'null', 'sec-fetch-site': 'same-site' }).expect(403);
    await post({ origin: 'null', 'sec-fetch-site': 'same-origin' }).expect(303);
  });
});

describe('a login that fails', () => {
  it('explains a wrong client id or secret', async () => {
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await register();

    // An unknown client: author does not send the browser back, it shows its own page.
    const unknown = await start(browser, { client_id: 'no-such-client', client_secret: '' });
    const refused = await author.get(pathOf(unknown)).expect(400);
    expect(refused.text).toContain('This app cannot sign you in');
    expect((await browser.get('/')).text).toContain('value="no-such-client"');

    const wrong = `wrong-${randomUUID()}`;
    const { res } = await logIn(browser, author, { ...app, secret: wrong });
    expect(res.status).toBe(400);
    expect(res.text).toContain('invalid_client');
    expect(res.text).toContain('client secret');
    expect(res.text).toContain('<a href="/">');
    expect(res.text).not.toContain(wrong);
    const home = (await browser.get('/')).text;
    expect(home).toContain(`value="${app.clientId}"`);
    expect(home).not.toContain(wrong);
  });

  it('shows the error that author sent back, escaped', async () => {
    const browser = openBrowser(demo);
    const url = await start(browser, { client_id: (await register()).clientId });
    const query = new URLSearchParams({
      error: 'access_denied',
      error_description: '<b>no</b>',
      state: new URL(url).searchParams.get('state') as string,
      iss: server.url,
    });
    const res = await browser.get(`/callback?${query}`).expect(400);
    expect(res.text).toContain('access_denied');
    expect(res.text).toContain('&lt;b&gt;no&lt;/b&gt;');
    expect(res.text).not.toContain('<b>');
  });

  it('refuses a state that it does not wait for', async () => {
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const { callback } = await logIn(browser, author, await register());
    // Used once.
    const replay = await browser.get(pathOf(callback)).expect(400);
    expect(replay.text).toContain('no longer current');
    expect(replay.text).toContain('<a href="/">');
    await openBrowser(demo).get(pathOf(callback)).expect(400);
    await openBrowser(demo).get('/callback').expect(400);
  });

  it('keeps waiting for its own state when another one arrives', async () => {
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await register();
    const url = await start(browser, { client_id: app.clientId, client_secret: app.secret });
    await browser.get('/callback?state=forged&code=x').expect(400);
    await browser.get(pathOf(await atAuthor(author, url))).expect(303);
  });

  it('says that author cannot be reached', async () => {
    const lost = await startDemo({ internalIssuerUrl: `http://127.0.0.1:${await freePort()}` });
    const warn = vi.spyOn(Logger.prototype, 'warn');
    const browser = openBrowser(lost);
    const res = await browser.post('/login').type('form').send({ client_id: 'mine' }).expect(502);
    expect(res.text).toContain('author cannot be reached');
    expect(res.text).toContain('<a href="/">');
    expect((await browser.get('/')).text).toContain('value="mine"');
    expect(warn).toHaveBeenCalledWith('Login failed: ECONNREFUSED');
    await lost.app.close();
  });

  it('says so when what answers is not the issuer it expects', async () => {
    // Discovery names another issuer: openid-client refuses it.
    const other = await startDemo({ issuer: server.address, internalIssuerUrl: server.address });
    const res = await openBrowser(other).post('/login').type('form').send({ client_id: 'x' });
    expect(res.status).toBe(502);
    expect(res.text).toContain('could not be completed');
    await other.app.close();
  });

  it('logs no secret, code or cookie', async () => {
    const lines: unknown[] = [];
    for (const level of ['log', 'warn', 'error'] as const) {
      vi.spyOn(Logger.prototype, level).mockImplementation((...args) => void lines.push(args));
    }
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await register();
    const wrong = `wrong-${randomUUID()}`;
    const { callback } = await logIn(browser, author, { ...app, secret: wrong });
    const logged = JSON.stringify(lines);
    expect(logged).toContain('invalid_client');
    expect(logged).not.toContain(wrong);
    expect(logged).not.toContain(new URL(callback).searchParams.get('code'));
  });
});
