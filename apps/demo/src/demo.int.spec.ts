import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer, request as httpRequest, type IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';
import { Logger } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import request from 'supertest';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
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
import { holdPort, startServer, type TestServer } from '../../server/test/harness.js';
import type { DemoConfig } from './config.js';
import { createApp } from './create-app.js';
import { Sessions } from './sessions.js';

interface Demo {
  url: string;
  address: string;
  app: NestExpressApplication;
}

let server: TestServer;
let demo: Demo;
let ada: Account;

async function startDemo(changes: Partial<DemoConfig> = {}): Promise<Demo> {
  const { port, release } = await holdPort();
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
  await release();
  await app.listen(port, '127.0.0.1'); // as the server's harness does, and for its reason
  return { url, address: `http://127.0.0.1:${port}`, app };
}

beforeAll(async () => {
  server = await startServer();
  demo = await startDemo();
});
// An account per test: author limits the sign-ins of one.
beforeEach(async () => {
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

async function register(type: 'web' | 'public' = 'web', at = demo): Promise<Registered> {
  const { app, secret } = await server.app.get(AppsService).create(
    appInput({
      type,
      redirectUris: [`${at.url}/callback`],
      postLogoutRedirectUris: [`${at.url}/`],
      audience: `${at.url}/api`,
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

/** The `name=value` that a response sets, to send back by hand. */
const pairOf = (res: { headers: Record<string, unknown> }): string =>
  cookieOf(res).split(';')[0] as string;

/** The start page for exactly this `Cookie` header. */
const homeWith = async (cookie: string, from = demo): Promise<string> =>
  (await request(from.address).get('/').set('cookie', cookie).expect(200)).text;

/** A session that holds `clientId`, as the cookie that a browser would send. */
async function sessionFor(clientId: string, at = demo): Promise<string> {
  const origin = at === demo ? demo.url : 'https://demo.example';
  const res = await request(at.address)
    .post('/login')
    .set('origin', origin)
    .type('form')
    .send({ client_id: clientId })
    .expect(303);
  return pairOf(res);
}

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
  it('logs in through a real server and greets by name', async () => {
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    await server.pool.query('UPDATE users SET name = $2 WHERE id = $1', [ada.id, 'Ada <b>L.</b>']);
    const asked = vi.spyOn(globalThis, 'fetch');
    await logIn(browser, author, await register());
    const page = (await browser.get('/').expect(200)).text;
    expect(page).toContain('<h1>Hello, Ada &lt;b&gt;L.&lt;/b&gt;</h1>');
    // At the internal address, as every request of the demo.
    expect(asked.mock.lastCall?.[0]).toBe(`${server.address}/userinfo`);
  });

  /** `/userinfo` answers this once, and everything else is the real author. */
  const answerUserInfo = (answer: () => Response): void => {
    const send = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) =>
      String(input).endsWith('/userinfo') ? answer() : send(input, init),
    );
  };

  it('greets by email without a name, and by subject without either', async () => {
    const { id: sub } = ada;
    for (const [claims, greeting] of [
      [{ email: 'ada@example.com' }, 'ada@example.com'],
      [{ name: '', email: 'ada@example.com' }, 'ada@example.com'],
      [{ name: { a: 1 }, email: ' ' }, sub],
      [{}, sub],
    ] as const) {
      answerUserInfo(() => Response.json({ sub, ...claims }));
      const [browser, author] = [openBrowser(demo), openBrowser(server)];
      await logIn(browser, author, await register());
      expect((await browser.get('/')).text).toContain(`<h1>Hello, ${greeting}</h1>`);
      vi.restoreAllMocks();
    }
  });

  it('is no login when /userinfo never answers', async () => {
    const silent = createServer(() => {}).listen(0, '127.0.0.1');
    await once(silent, 'listening');
    const { port } = silent.address() as AddressInfo;
    const send = globalThis.fetch;
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) =>
      String(input).endsWith('/userinfo')
        ? send(`http://127.0.0.1:${port}/userinfo`, init)
        : send(input, init),
    );
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await register();
    const url = await start(browser, { client_id: app.clientId, client_secret: app.secret });
    const callback = await atAuthor(author, url);
    // The limit of the demo, only shorter: it holds for each request, and /userinfo is the last.
    const timeout = AbortSignal.timeout.bind(AbortSignal);
    const limits = vi.spyOn(AbortSignal, 'timeout').mockImplementation(() => timeout(300));
    const warn = vi.spyOn(Logger.prototype, 'warn');
    const res = await browser.get(pathOf(callback)).expect(502);
    expect(limits.mock.lastCall).toEqual([10_000]);
    expect(res.text).toContain('did not tell the demo who you are');
    expect(warn).toHaveBeenCalledWith('Login failed: /userinfo OAUTH_TIMEOUT');
    expect(cookieOf(res)).toBe('');
    expect((await browser.get('/')).text).not.toContain('Hello,');
    silent.closeAllConnections();
    silent.close();
  });

  const refusal = { 'www-authenticate': 'Bearer error="invalid_token"' };
  it.each<[string, () => Response, string]>([
    [
      'refuses the token',
      () => Response.json({}, { status: 401, headers: refusal }),
      'OAUTH_WWW_AUTHENTICATE_CHALLENGE',
    ],
    ['fails', () => Response.json({}, { status: 500 }), 'OAUTH_RESPONSE_IS_NOT_CONFORM'],
    [
      'tells about somebody else',
      () => Response.json({ sub: 'other', name: 'Eve' }),
      'OAUTH_JSON_ATTRIBUTE_COMPARISON_FAILED',
    ],
    [
      'does not answer',
      () => {
        throw new TypeError('fetch failed', { cause: { code: 'ECONNRESET' } });
      },
      'ECONNRESET',
    ],
  ])('is no login when /userinfo %s', async (_, answer, code) => {
    const warn = vi.spyOn(Logger.prototype, 'warn');
    answerUserInfo(answer);
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await register();
    const { res } = await logIn(browser, author, app);
    expect(res.status).toBe(502);
    expect(res.text).toContain('did not tell the demo who you are');
    expect(res.text).toContain('<a href="/">');
    expect(warn).toHaveBeenCalledWith(`Login failed: /userinfo ${code}`);
    // Back at the form, as after any other failure: nobody is signed in.
    expect(cookieOf(res)).toBe('');
    const home = (await browser.get('/')).text;
    expect(home).not.toContain('Hello,');
    expect(home).toContain(`value="${app.clientId}"`);
  });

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
    expect(page).toContain(`Hello, ${ada.name}`);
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
    expect((await browser.get('/')).text).toContain(`Hello, ${ada.name}`);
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

  it('takes a cookie that comes twice for none: one of the two may be planted', async () => {
    const [mine, planted] = [await sessionFor('mine'), await sessionFor('planted')];
    expect(await homeWith(mine)).toContain('value="mine"');
    for (const both of [`${planted}; ${mine}`, `${mine}; ${planted}`]) {
      const page = await homeWith(both);
      expect(page).not.toMatch(/value="(mine|planted)"/);
    }
  });

  it('trims from a cookie only the spaces that a header allows', async () => {
    const mine = await sessionFor('mine');
    expect(await homeWith(`other=1;\t ${mine} ;x=2`)).toContain('value="mine"');
    // Not the demo's cookie to a browser, so not to the demo either.
    expect(await homeWith(`\u00a0${mine}`)).not.toContain('value="mine"');
  });

  it('marks the cookie Secure and __Host- when the demo is on https', async () => {
    const secure = await startDemo({ publicUrl: 'https://demo.example' });
    const mine = await sessionFor('mine', secure);
    expect(mine).toMatch(/^__Host-author-demo=[\w-]{43}$/);
    const res = await request(secure.address)
      .post('/login')
      .set('origin', 'https://demo.example')
      .type('form')
      .send({ client_id: 'x' });
    expect(cookieOf(res)).toContain('; Path=/; HttpOnly; Secure; SameSite=Lax');
    expect(await homeWith(mine, secure)).toContain('value="mine"');
    // A cookie without the prefix may come from another host of the site.
    expect(await homeWith(mine.replace('__Host-', ''), secure)).not.toContain('value="mine"');
    const reset = await request(secure.address)
      .post('/start-over')
      .set('origin', 'https://demo.example')
      .expect(303);
    expect(cookieOf(reset)).toMatch(/^__Host-author-demo=;.*Secure/);
    await secure.app.close();
  });

  /** "Test login again" as a browser that holds `cookie` posts it. */
  const testAgain = (cookie: string) =>
    request(demo.address)
      .post('/login')
      .set('origin', demo.url)
      .set('cookie', cookie)
      .type('form')
      .send({});

  it('completes the last of two "Test login again", and keeps the credentials', async () => {
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await register();
    const cookie = pairOf((await logIn(browser, author, app)).res);
    // A double click, with the first one's discovery the slower of the two.
    let release!: () => void;
    const held = new Promise<void>(resolve => (release = resolve));
    const send = globalThis.fetch;
    const spy = vi.spyOn(globalThis, 'fetch').mockImplementationOnce(async (...args) => {
      await held;
      return send(...args);
    });
    const first = testAgain(cookie).then(res => res);
    await vi.waitFor(() => expect(spy).toHaveBeenCalled());
    const second = await testAgain(cookie).expect(303);
    release();
    for (const { status, headers } of [await first, second]) {
      expect(status).toBe(303);
      expect(new URL(headers.location as string).origin).toBe(server.url);
    }

    const callback = await atAuthor(author, second.headers.location as string);
    const done = await request(demo.address).get(pathOf(callback)).set('cookie', cookie);
    expect(done.status).toBe(303);
    expect(await homeWith(pairOf(done))).toContain(`Hello, ${ada.name}`);
    await testAgain(pairOf(done)).expect(303);
  });

  it('shows the form again when "Test login again" fails', async () => {
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await register();
    await logIn(browser, author, app);
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new TypeError('fetch failed'));
    await browser.post('/login').type('form').send({}).expect(502);
    expect((await browser.get('/')).text).toContain(`value="${app.clientId}"`);
  });

  it('leaves nothing behind after a login, another one and "Start over"', async () => {
    const own = await startDemo();
    const [browser, author] = [openBrowser(own), openBrowser(server)];
    const app = await register('web', own);
    const issued: string[] = [];
    const keep = (res: { headers: Record<string, unknown> }) => {
      if (cookieOf(res)) issued.push(pairOf(res));
    };
    for (const fields of [{ client_id: app.clientId, client_secret: app.secret }, {}]) {
      const started = await browser.post('/login').type('form').send(fields).expect(303);
      const callback = await atAuthor(author, started.headers.location as string);
      keep(started);
      keep(await browser.get(pathOf(callback)).expect(303));
    }
    await browser.post('/start-over').expect(303);

    // One from the form, and one from each callback.
    expect(new Set(issued).size).toBe(3);
    for (const cookie of issued) {
      const page = await homeWith(cookie, own);
      expect(page).not.toContain('Hello,');
      expect(page).not.toContain(app.clientId);
    }
    expect(own.app.get(Sessions).size).toBe(0);
    await own.app.close();
  });

  it('ends the earlier session when the form starts another login', async () => {
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await register();
    const before = pairOf((await logIn(browser, author, app)).res);
    await start(browser, { client_id: app.clientId, client_secret: app.secret });
    const page = await homeWith(before);
    expect(page).not.toContain('Hello,');
    expect(page).not.toContain(app.clientId);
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
    expect((await browser.get('/')).text).toContain(`Hello, ${ada.name}`);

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

  it('takes only the query of a request target that names a whole address', async () => {
    const { port } = new URL(demo.url);
    const sent = httpRequest({
      host: '127.0.0.1',
      port,
      path: 'http://evil.example/callback?state=x',
    }).end();
    const [res] = (await once(sent, 'response')) as [IncomingMessage];
    res.resume();
    expect(res.statusCode).toBe(400);
  });

  it('says that author cannot be reached', async () => {
    const closed = await holdPort();
    await closed.release(); // nothing listens there
    const lost = await startDemo({ internalIssuerUrl: `http://127.0.0.1:${closed.port}` });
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

  it('logs no secret, code, cookie or token', async () => {
    const lines: unknown[] = [];
    for (const level of ['log', 'warn', 'error', 'debug', 'verbose'] as const) {
      vi.spyOn(Logger.prototype, level).mockImplementation((...args) => void lines.push(args));
    }
    const [browser, author] = [openBrowser(demo), openBrowser(server)];
    const app = await register();
    const wrong = `wrong-${randomUUID()}`;
    const secrets = [wrong, app.secret];
    for (const secret of [wrong, app.secret]) {
      const started = await browser
        .post('/login')
        .type('form')
        .send({ client_id: app.clientId, client_secret: secret });
      const callback = await atAuthor(author, started.headers.location as string);
      const done = await browser.get(pathOf(callback));
      expect(done.status).toBe(secret === wrong ? 400 : 303);
      secrets.push(new URL(callback).searchParams.get('code') as string);
      // The values of the cookies of both answers.
      for (const res of [started, done]) {
        if (cookieOf(res)) secrets.push(pairOf(res).split('=')[1] as string);
      }
    }
    const logged = JSON.stringify(lines);
    expect(logged).toContain('invalid_client'); // the failed login did leave its line
    expect(secrets).toHaveLength(7);
    for (const secret of secrets) expect(logged).not.toContain(secret);
    expect(logged).not.toContain('eyJ'); // no token of the login that worked
  });
});
