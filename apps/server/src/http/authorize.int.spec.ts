import { randomUUID } from 'node:crypto';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { Logger } from '@nestjs/common';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  ACTOR,
  addApp,
  appInput,
  authorizeParams,
  authorizeUrl,
  CALLBACK,
  editApp,
} from '../../test/apps.js';
import {
  type Account,
  addAccount,
  type Browser,
  changePassword,
  continuation,
  hiddenFields,
  login as postLogin,
  openBrowser,
} from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import type { AppRecord } from '../apps/apps.repository.js';
import { AppsService } from '../apps/apps.service.js';
import { newOpaque } from '../opaque.js';
import { SsoService } from '../sso/sso.service.js';
import { TokenIssuer } from '../tokens/token-issuer.js';

const START_AGAIN = /Start again from your app/;
const LOGIN = /^\/login\?request=([A-Za-z0-9_-]{43})$/;
const NEW_PASSWORD = 'a brand new passphrase';

let server: TestServer;
let ada: Account;
let app: AppRecord;
beforeAll(async () => {
  server = await startServer();
  app = await addApp(server);
});
beforeEach(async () => {
  ada = await addAccount(server); // the login limits are per account
});
afterAll(() => server.close());
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

type Page = Awaited<ReturnType<Browser['get']>>;

const open = () => openBrowser(server);
const locationOf = (res: Page): string => String(res.headers.location);
const requestOf = (location: string): string => LOGIN.exec(location)![1]!;
/** Sends the login form of the page at `location`. */
const login = (browser: Browser, account: Account, location: string) =>
  postLogin(browser, account, { request: requestOf(location) });
/** From the page after a login to wherever that takes the browser. */
const follow = (browser: Browser, page: Page) => browser.get(continuation(page));
/** Sends the login form, and lets the browser go on to the app. */
const loginAndFollow = async (browser: Browser, account: Account, location: string) =>
  follow(browser, await login(browser, account, location).expect(200));
const formAction = (res: Page) =>
  /form-action ([^;]*)/.exec(String(res.headers['content-security-policy']))?.[1];

/** From the app to the login page's address. */
async function begin(
  browser: Browser,
  target: AppRecord = app,
  changes?: Parameters<typeof authorizeUrl>[1],
): Promise<string> {
  const res = await browser.get(authorizeUrl(target, changes)).expect(303);
  expect(locationOf(res)).toMatch(LOGIN);
  return locationOf(res);
}

async function signedIn(account = ada): Promise<Browser> {
  const browser = open();
  await postLogin(browser, account).expect(303);
  return browser;
}

/** The parameters that the app receives. */
function received(res: Page, redirectUri = CALLBACK): Record<string, string> {
  expect(res.status).toBe(303);
  const url = new URL(locationOf(res));
  expect(url.origin + url.pathname).toBe(redirectUri);
  return Object.fromEntries(url.searchParams);
}

const codesOf = async ({ clientId }: AppRecord) =>
  (await server.pool.query('SELECT * FROM authorization_codes WHERE client_id = $1', [clientId]))
    .rows;
const requestCount = async () =>
  (await server.pool.query('SELECT count(*)::int AS n FROM authorization_requests')).rows[0].n;

const code = expect.stringMatching(/^[A-Za-z0-9_-]{43}$/);

describe('/authorize', () => {
  it('goes to login and comes back with a code', async () => {
    const browser = open();
    const location = await begin(browser);
    const page = await browser.get(location).expect(200);
    expect(page.text).toContain(`name="request" value="${requestOf(location)}"`);
    const signedIn = await login(browser, ada, location).expect(200);
    expect(signedIn.headers).not.toHaveProperty('location');
    expect(continuation(signedIn)).toBe(location);
    const res = await browser.get(location).expect(303);
    const back = new URL(locationOf(res));
    expect(back.origin + back.pathname).toBe('https://app.example/cb');
    expect([...back.searchParams.keys()].sort()).toEqual(['code', 'iss', 'state']);
    expect(received(res)).toEqual({ code, state: 'xyz', iss: server.url });
  });

  it('skips the form for a second app (SSO)', async () => {
    const redirectUri = 'https://second.example/cb?tenant=a';
    const second = await addApp(server, { redirectUris: [redirectUri] });
    const browser = await signedIn();
    const location = await begin(browser, second, { redirect_uri: redirectUri, state: null });
    const res = await browser.get(location);
    expect(received(res, 'https://second.example/cb')).toEqual({
      tenant: 'a',
      code,
      iss: server.url,
    });
  });

  it('asks again with prompt=login, once', async () => {
    const browser = await signedIn();
    const location = await begin(browser, app, { prompt: 'login' });
    expect((await browser.get(location).expect(200)).text).toContain('<form');
    expect(received(await loginAndFollow(browser, ada, location))).toMatchObject({ code });
    // Signed in for that request only: the next one asks again.
    await browser.get(await begin(browser, app, { prompt: 'login' })).expect(200, /<form/);
  });

  it('asks again when the login is older than max_age, and does not loop with a small one', async () => {
    const browser = await signedIn();
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 10_000 });
    const location = await begin(browser, app, { max_age: '1' });
    await browser.get(location).expect(200, /<form/);
    expect(received(await browser.get(await begin(browser, app, { max_age: '60' })))).toMatchObject(
      { code },
    );
    const page = await login(browser, ada, location).expect(200);
    vi.setSystemTime(Date.now() + 5000); // older than max_age, but made for this request
    expect(received(await follow(browser, page))).toMatchObject({ code });
  });

  it('returns login_required for prompt=none without a session', async () => {
    const browser = open();
    const location = await begin(browser, app, { prompt: 'none' });
    const refused = { error: 'login_required', state: 'xyz', iss: server.url };
    expect(received(await browser.get(location))).toMatchObject(refused);
    await browser.get(location).expect(400, START_AGAIN); // answered already
    const res = await (await signedIn()).get(await begin(open(), app, { prompt: 'none' }));
    expect(received(res)).toEqual({ code, state: 'xyz', iss: server.url });
  });

  describe('with the ID token of Ada as id_token_hint', () => {
    const hintFor = async ({ id }: Account): Promise<string> =>
      server.app.get(TokenIssuer).idToken(
        {
          subject: id,
          clientId: app.clientId,
          sid: randomUUID(),
          audience: null,
          scope: ['openid'],
          amr: ['pwd'],
          authTimeMs: 1,
        },
        undefined,
      );
    const refused = { error: 'login_required', state: 'xyz' };

    it('answers with Ada when she is signed in', async () => {
      const browser = await signedIn();
      const changes = { prompt: 'none', id_token_hint: await hintFor(ada) };
      const res = await browser.get(await begin(browser, app, changes));
      expect(received(res)).toMatchObject({ code });
    });

    it('answers login_required with prompt=none while Bob is signed in', async () => {
      const own = await addApp(server);
      const browser = await signedIn(await addAccount(server));
      const changes = { prompt: 'none', id_token_hint: await hintFor(ada) };
      const res = await browser.get(await begin(browser, own, changes));
      expect(received(res)).toMatchObject(refused);
      expect(await codesOf(own)).toEqual([]);
    });

    it('asks who it is while Bob is signed in, and takes only Ada', async () => {
      const [bob, own] = [await addAccount(server), await addApp(server)];
      const changes = { id_token_hint: await hintFor(ada) };
      for (const [account, answer] of [
        [bob, refused],
        [ada, { code }],
      ] as const) {
        const browser = await signedIn(bob);
        const location = await begin(browser, own, changes);
        const page = await browser.get(location).expect(200, /<form/);
        // Anybody can write a hint: the page does not say whose account it names.
        expect(page.text).not.toContain(ada.email);
        const res = await loginAndFollow(browser, account, location);
        expect(received(res)).toMatchObject(answer);
      }
      expect(await codesOf(own)).toMatchObject([{ user_id: ada.id }]);
    });
  });

  it('prefills the email from login_hint, escaped', async () => {
    const browser = open();
    const page = await browser.get(await begin(browser, app, { login_hint: '"><b>@x' }));
    expect(page.text).toContain('value="&quot;&gt;&lt;b&gt;@x"');
    expect(page.text).not.toContain('<b>');
    const failed = await login(browser, { ...ada, password: 'x' }, await begin(browser)).expect(
      401,
    );
    expect(failed.text).toContain(`value="${ada.email}"`); // what was typed, from then on
  });

  it('shows the same page for a disabled app as for an unknown one', async () => {
    const disabled = await addApp(server);
    await server.app.get(AppsService).setDisabled(disabled.clientId, true, ACTOR);
    const service = await addApp(server, {
      type: 'service',
      redirectUris: [],
      audience: 'https://api.example',
    });
    const answer = async (clientId: string) => {
      const res = await open().get(authorizeUrl({ clientId })).expect(400);
      expect(res.headers).not.toHaveProperty('location');
      return res.text;
    };
    const unknown = await answer('unknown');
    expect(unknown).toContain('<h1>');
    expect(await answer(disabled.clientId)).toBe(unknown);
    expect(await answer(service.clientId)).toBe(unknown);
    expect(await answer('\u0000')).toBe(unknown);
    expect(await answer('')).toBe(unknown);
  });

  it('accepts POST /authorize from another site', async () => {
    const res = await fetch(`${server.address}/authorize`, {
      method: 'POST',
      redirect: 'manual',
      headers: { origin: 'https://app.example', 'sec-fetch-site': 'cross-site' },
      body: authorizeParams(app),
    });
    expect(res.status).toBe(303);
    expect(res.headers.get('location')).toMatch(LOGIN);
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
  });

  it('reads a POST from its form only', async () => {
    const post = (url: string) => open().post(url).set('accept', 'text/html');
    await post(authorizeUrl(app)).expect(400);
    await post('/authorize')
      .type('form')
      .send(authorizeParams(app, { client_id: null }).toString())
      .expect(400);
    await post('/authorize')
      .send(Object.fromEntries(authorizeParams(app)))
      .expect(400); // JSON
    const repeated = authorizeParams(app, { nonce: ['a', 'b'] }).toString();
    const res = await post(authorizeUrl(app)).type('form').send(repeated);
    expect(received(res)).toMatchObject({ error: 'invalid_request', state: 'xyz' });
  });

  it('never redirects to an unregistered URI', async () => {
    for (const redirect_uri of [
      'https://evil.example',
      `${CALLBACK}/`,
      null,
      [CALLBACK, CALLBACK],
    ]) {
      const res = await open().get(authorizeUrl(app, { redirect_uri, response_type: 'token' }));
      expect(res.status).toBe(400);
      expect(res.headers).not.toHaveProperty('location');
      expect(res.text).not.toContain('evil.example');
    }
  });

  it('sends any other error back to the app, and stores nothing', async () => {
    const before = await requestCount();
    const res = await open().get(authorizeUrl(app, { code_challenge_method: 'plain' }));
    expect(received(res)).toEqual({
      error: 'invalid_request',
      error_description: 'The code_challenge_method must be S256.',
      state: 'xyz',
      iss: server.url,
    });
    // Postgres would refuse to store this one.
    const claims = Buffer.from('{"sub":"\\ud800"}').toString('base64url');
    const hinted = await open().get(authorizeUrl(app, { id_token_hint: `e30.${claims}.x` }));
    expect(received(hinted)).toMatchObject({ error: 'invalid_request' });
    const long = await open().get(authorizeUrl(app, { state: 'a'.repeat(4097) }));
    expect(received(long)).not.toHaveProperty('state');
    expect(await requestCount()).toBe(before);
  });

  it('never looks at the session', async () => {
    const find = vi.spyOn(server.app.get(SsoService), 'find');
    const browser = await signedIn();
    const res = await browser.get(authorizeUrl(app)).expect(303);
    expect(locationOf(res)).toMatch(LOGIN);
    expect(res.headers).not.toHaveProperty('set-cookie');
    expect(find).not.toHaveBeenCalled();
  });

  it('answers one address 60 times per minute, GET and POST together', async () => {
    const browser = open();
    const post = () =>
      browser.post('/authorize').type('form').send(authorizeParams(app).toString());
    for (let i = 0; i < 30; i++) {
      await browser.get(authorizeUrl(app)).expect(303);
      await post().expect(303);
    }
    const before = await requestCount();
    await browser.get(authorizeUrl(app)).expect(429, /Wait 15 minutes, then try again\./);
    await post().expect(429);
    expect(await requestCount()).toBe(before);
    await open().get(authorizeUrl(app)).expect(303); // another address
  });

  it('counts what a page of another site embeds apart from the logins', async () => {
    const browser = open();
    const from = (dest: string) => browser.get(authorizeUrl(app)).set('sec-fetch-dest', dest);
    // Speculation rules: the request of a page to go to, before anybody does.
    const prefetch = () => from('document').set('sec-purpose', 'prefetch');
    for (let i = 0; i < 20; i++) {
      await from('image').expect(303);
      await from('iframe').expect(303);
      await prefetch().expect(303);
    }
    await from('empty').expect(429);
    await prefetch().expect(429);
    await from('document').expect(303);
    for (let i = 0; i < 59; i++) await browser.get(authorizeUrl(app)).expect(303);
    await from('document').expect(429);
  });

  it('counts the addresses of one IPv6 /56, which is what a home gets, as one', async () => {
    const from = (address: string) =>
      open().get(authorizeUrl(app)).set('x-forwarded-for', address).redirects(0);
    for (let i = 0; i < 30; i++) {
      await from('2001:db8:1:200::1').expect(303);
      await from(`2001:db8:1:2${(i + 1).toString(16).padStart(2, '0')}:ffff::9`).expect(303);
    }
    await from('2001:db8:1:2ff:abcd::').expect(429);
    await from('2001:db8:1:300::1').expect(303);
  });
});

describe('a login for an app', () => {
  it('issues nothing when the app lost that redirect URI, or was deleted, while the user was logging in', async () => {
    const service = server.app.get(AppsService);
    const edits: ((id: string) => Promise<unknown>)[] = [
      id => editApp(service, id, appInput({ redirectUris: ['https://app.example/other'] })),
      id => service.delete(id, ACTOR),
    ];
    for (const edit of edits) {
      const edited = await addApp(server);
      const browser = open();
      const location = await begin(browser, edited);
      await browser.get(location).expect(200);
      await edit(edited.clientId);
      const res = await login(browser, ada, location).expect(400, START_AGAIN);
      expect(res.headers).not.toHaveProperty('location');
      await browser.get(location).expect(400, START_AGAIN);
      expect(await codesOf(edited)).toEqual([]);
    }
  });

  it('issues nothing when the app changes while the code is being made', async () => {
    const edited = await addApp(server);
    const browser = open();
    const location = await begin(browser, edited);
    const page = await login(browser, ada, location).expect(200);
    const find = SsoService.prototype.find;
    // After the request was read and found valid.
    vi.spyOn(server.app.get(SsoService), 'find').mockImplementationOnce(async function (
      this: SsoService,
      ...args
    ) {
      await server.app.get(AppsService).setDisabled(edited.clientId, true, ACTOR);
      return find.apply(this, args);
    });
    await follow(browser, page).expect(400, START_AGAIN);
    expect(await codesOf(edited)).toEqual([]);
    await browser.get('/login').expect(200, /You are signed in/);
  });

  it('answers "Start again from your app" when the login form of a finished request is sent again', async () => {
    const own = await addApp(server);
    const browser = open();
    const location = await begin(browser, own);
    expect(received(await loginAndFollow(browser, ada, location))).toMatchObject({ code });
    await login(browser, ada, location).expect(400, START_AGAIN);
    await browser.get(location).expect(400, START_AGAIN);
    expect(await codesOf(own)).toHaveLength(1);
  });

  it('ends at the app, with one code, when the form is sent twice', async () => {
    const own = await addApp(server);
    const browser = open();
    const location = await begin(browser, own);
    // A double click: both posts start without a session.
    const pages = await Promise.all([1, 2].map(() => login(browser, ada, location)));
    expect(pages.map(page => page.status)).toEqual([200, 200]);
    // Slower, but the request still waits.
    pages.push(await login(browser, ada, location).expect(200));
    for (const page of pages) expect(continuation(page)).toBe(location);
    expect(await codesOf(own)).toEqual([]);
    expect(received(await browser.get(location))).toMatchObject({ code });
    expect(await codesOf(own)).toHaveLength(1);
  });

  it('checks the request before the password', async () => {
    const log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => {});
    const browser = open();
    const res = await postLogin(browser, ada, { request: newOpaque() }).expect(400, START_AGAIN);
    expect(res.headers).not.toHaveProperty('set-cookie');
    expect(log).not.toHaveBeenCalled(); // neither login.succeeded nor login.failed
  });

  it('forgets a request after 10 minutes', async () => {
    const browser = open();
    const location = await begin(browser);
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 600_000 });
    await browser.get(location).expect(400, START_AGAIN);
    await login(browser, ada, location).expect(400, START_AGAIN);
  });

  it('comes back to the app after a temporary password was replaced', async () => {
    const eve = await addAccount(server, { mustChangePassword: true });
    const browser = open();
    const location = await begin(browser, app, { max_age: '0' });
    const request = requestOf(location);
    const next = `/login/password?request=${request}`;
    await login(browser, eve, location).expect(303).expect('location', next);
    // Somebody else knows that password: with it, nobody has agreed to anything yet.
    const { rows } = await server.pool.query<{ sid: string | null }>(
      'SELECT confirmed_sid AS sid FROM authorization_requests WHERE id = $1',
      [request],
    );
    expect(rows).toEqual([{ sid: null }]);
    await browser.get(next).expect(200, /to continue to <strong>[^<]+<\/strong>/);
    await changePassword(browser, 'short', { request }).expect(400);
    const changed = await changePassword(browser, NEW_PASSWORD, { request }).expect(200);
    expect(received(await follow(browser, changed))).toEqual({
      code,
      state: 'xyz',
      iss: server.url,
    });
  });

  describe('with two tabs on "Choose a new password", each for an app', () => {
    /** Both tabs are there, and the account that must choose. */
    async function twoTabs() {
      const eve = await addAccount(server, { mustChangePassword: true });
      const browser = open();
      const second = await addApp(server);
      const [one, two] = [await begin(browser), await begin(browser, second)];
      for (const tab of [one, two]) await login(browser, eve, tab).expect(303);
      const submit = (tab: string) =>
        changePassword(browser, NEW_PASSWORD, { request: requestOf(tab) }).expect(200);
      return { browser, second, one, two, submit };
    }

    // A redirect would be followed inside the form's chain, where form-action stops the app's URL.
    async function expectSecondTabAtItsApp(
      { browser, second, two }: Awaited<ReturnType<typeof twoTabs>>,
      page: Page,
    ) {
      expect(page.headers).not.toHaveProperty('location');
      expect(continuation(page)).toBe(two);
      expect(page.text).toContain('Continue to sign in.');
      expect(await codesOf(second)).toEqual([]);
      expect(received(await follow(browser, page))).toMatchObject({ code });
      await browser.get(two).expect(400, START_AGAIN);
      expect(await codesOf(second)).toHaveLength(1);
    }

    it('takes the second to its app when the first has finished', async () => {
      const tabs = await twoTabs();
      const { browser, one, two, submit } = tabs;
      expect(received(await follow(browser, await submit(one)))).toMatchObject({ code });
      await expectSecondTabAtItsApp(tabs, await submit(two));
    });

    it('takes the second to its app when the first finishes while it is being answered', async () => {
      const tabs = await twoTabs();
      const passwords = server.app.get(PasswordService);
      const hash = passwords.hash.bind(passwords);
      vi.spyOn(passwords, 'hash').mockImplementationOnce(async password => {
        await tabs.submit(tabs.one);
        return hash(password);
      });
      await expectSecondTabAtItsApp(tabs, await tabs.submit(tabs.two));
    });
  });

  it('goes back to the login page when the session ends before the code is made', async () => {
    const browser = await signedIn();
    const location = await begin(browser);
    const sso = server.app.get(SsoService);
    const find = sso.find.bind(sso);
    vi.spyOn(sso, 'find').mockImplementationOnce(async cookie => {
      const session = await find(cookie);
      await sso.end(cookie);
      return session;
    });
    await browser.get(location).expect(303).expect('location', location);
    await browser.get(location).expect(200, /<form/);
    expect(received(await loginAndFollow(browser, ada, location))).toMatchObject({ code });
  });
});

describe('a native app', () => {
  const NATIVE = 'http://127.0.0.1:51004/cb';
  const SCHEME = 'com.example.app:/cb';
  let native: AppRecord;
  beforeEach(async () => {
    const redirectUris = ['http://127.0.0.1/cb', SCHEME, CALLBACK];
    native = await addApp(server, { type: 'public', name: 'Notes <b>', redirectUris });
  });

  const beginNative = (browser: Browser, changes = {}) =>
    begin(browser, native, { redirect_uri: NATIVE, ...changes });
  /** The question, which nothing answers by itself. */
  async function asked(browser: Browser, location: string, { email } = ada): Promise<Page> {
    const page = await browser.get(location).expect(200);
    expect(page.text).toContain(`<h1>Continue to Notes &lt;b&gt; as ${email}?</h1>`);
    expect(page.text.match(/<button/g)).toHaveLength(1);
    expect(page.text).not.toMatch(/http-equiv="refresh"|<script/);
    expect(hiddenFields(page)).toEqual({ request: requestOf(location), sid: expect.any(String) });
    return page;
  }
  const sendForm = (browser: Browser, question: Page) =>
    browser.post('/login/confirm').type('form').send(hiddenFields(question));

  it.each([NATIVE, SCHEME])('gets no code before a signed-in user says yes: %s', async uri => {
    const browser = await signedIn();
    const location = await beginNative(browser, { redirect_uri: uri });
    const question = await asked(browser, location);
    const page = await sendForm(browser, question).expect(200);
    expect([question, page].map(formAction)).toEqual(["'self'", "'self'"]);
    // Never to the app itself: `form-action` would stop it there.
    expect(page.headers).not.toHaveProperty('location');
    expect(continuation(page)).toBe(location);
    expect(await codesOf(native)).toEqual([]);
    const back = locationOf(await follow(browser, page).expect(303));
    expect(back.startsWith(`${uri}?code=`)).toBe(true);
    expect(await codesOf(native)).toMatchObject([{ user_id: ada.id }]);
    // Yes to one request says nothing about the next.
    await asked(browser, await beginNative(browser));
  });

  it('gets one code when the form is sent many times, and none of them counts as a login', async () => {
    const browser = await signedIn();
    const location = await beginNative(browser);
    const question = await asked(browser, location);
    const pages = await Promise.all(Array.from({ length: 31 }, () => sendForm(browser, question)));
    for (const page of pages) expect(continuation(page)).toBe(location);
    expect(received(await browser.get(location), NATIVE)).toMatchObject({ code });
    expect(await codesOf(native)).toHaveLength(1);
    await sendForm(browser, question).expect(400, START_AGAIN);
    await postLogin(browser, ada).expect(303); // an address has 30 of these a minute
  });

  it('gets interaction_required with prompt=none', async () => {
    const browser = await signedIn();
    const location = await beginNative(browser, { prompt: 'none' });
    expect(received(await browser.get(location), NATIVE)).toEqual({
      error: 'interaction_required',
      error_description: 'The user must confirm that they want to continue.',
      state: 'xyz',
      iss: server.url,
    });
    await browser.get(location).expect(400, START_AGAIN);
    expect(await codesOf(native)).toEqual([]);
  });

  it('gets nothing out of a login for another app, however new that is', async () => {
    // A program makes the requests by itself, and waits for somebody to sign in to anything.
    const program = open();
    const location = await beginNative(program);
    const silent = await beginNative(program, { prompt: 'none' });
    const browser = open();
    const other = await begin(browser);
    expect(received(await loginAndFollow(browser, ada, other))).toMatchObject({ code });
    await asked(browser, location);
    expect(received(await browser.get(silent), NATIVE)).toMatchObject({
      error: 'interaction_required',
    });
    expect(await codesOf(native)).toEqual([]);
  });

  it.each([{}, { prompt: 'login' }])(
    'asks nothing more of a user who signed in for it, %o',
    async changes => {
      const browser = open();
      const location = await beginNative(browser, changes);
      const res = await loginAndFollow(browser, ada, location);
      expect(received(res, NATIVE)).toMatchObject({ code });
    },
  );

  it('asks nothing more of a user who chose a new password for it', async () => {
    const eve = await addAccount(server, { mustChangePassword: true });
    const browser = open();
    const location = await beginNative(browser);
    await login(browser, eve, location).expect(303);
    const request = requestOf(location);
    const changed = await changePassword(browser, NEW_PASSWORD, { request }).expect(200);
    expect(received(await follow(browser, changed), NATIVE)).toMatchObject({ code });
  });

  it('gets one code when the login form is sent twice, whichever cookie the browser keeps', async () => {
    const browser = open();
    const location = await beginNative(browser);
    // Two sessions, like after a double click: each answer has the cookie of its own.
    const [first, second] = [browser, open()];
    for (const one of [first, second]) await login(one, ada, location).expect(200);
    // The second is the one on the request, so the first is asked, and gets there all the same.
    const page = await sendForm(first, await asked(first, location)).expect(200);
    expect(received(await follow(first, page), NATIVE)).toMatchObject({ code });
    // With the cookie of the first, the second goes on with its session.
    const again = await beginNative(browser);
    await login(browser, ada, again).expect(200);
    await login(browser, ada, again).expect(200);
    expect(received(await browser.get(again), NATIVE)).toMatchObject({ code });
    expect(await codesOf(native)).toHaveLength(2);
  });

  it('is not asked about at an https address, which only its owner has', async () => {
    const browser = await signedIn();
    expect(received(await browser.get(await begin(browser, native)))).toMatchObject({ code });
  });

  it('has the yes of one session only', async () => {
    const bob = await addAccount(server);
    const [browser, other] = [await signedIn(), await signedIn(bob)];
    const location = await beginNative(browser);
    await sendForm(browser, await asked(browser, location)).expect(200);
    await asked(other, location, bob);
    // What a reset of one's own password does to the session that goes on.
    const newSid = 'UPDATE sso_sessions SET sid = gen_random_uuid() WHERE user_id = $1';
    await server.pool.query(newSid, [ada.id]);
    await asked(browser, location);
    expect(await codesOf(native)).toEqual([]);
  });

  it('has the yes of the user that the page named, and not of who signed in since', async () => {
    const bob = await addAccount(server);
    const browser = await signedIn();
    const location = await beginNative(browser);
    const question = await asked(browser, location);
    await postLogin(browser, bob).expect(303); // in another tab
    const page = await sendForm(browser, question).expect(200);
    expect(continuation(page)).toBe(location);
    await asked(browser, location, bob);
    // Nor of who signed in after a yes.
    await sendForm(browser, await asked(browser, location, bob)).expect(200);
    await postLogin(browser, ada).expect(303);
    await asked(browser, location);
    expect(await codesOf(native)).toEqual([]);
  });

  it('takes no yes from another site, nor from nobody', async () => {
    const browser = await signedIn();
    const location = await beginNative(browser);
    const question = await asked(browser, location);
    await sendForm(browser, question).set('origin', 'https://evil.example').expect(403);
    await asked(browser, location);
    const nobody = open();
    expect(continuation(await sendForm(nobody, question).expect(200))).toBe(location);
    await nobody.get(location).expect(200, /name="password"/);
    await asked(browser, location);
    await nobody.post('/login/confirm').expect(303).expect('location', '/login'); // no request
  });
});

describe('form-action', () => {
  // Chromium and WebKit apply it to every redirect that follows a post, also those of the app.
  it("is 'self' on every page of a login for an app", async () => {
    const eve = await addAccount(server, { mustChangePassword: true });
    const browser = open();
    const location = await begin(browser);
    const request = requestOf(location);
    const pages = [
      await browser.get(location).expect(200),
      await login(browser, { ...eve, password: 'x' }, location).expect(401),
      await login(browser, eve, location).expect(303),
      await browser.get(`/login/password?request=${request}`).expect(200),
      await changePassword(browser, 'short', { request }).expect(400),
      await changePassword(browser, NEW_PASSWORD, { request }).expect(200),
    ];
    expect(pages.map(formAction)).toEqual(pages.map(() => "'self'"));
    // Only the last one goes on by itself.
    const refreshes = pages.map(({ text }) => text.includes('http-equiv="refresh"'));
    expect(refreshes).toEqual([false, false, false, false, false, true]);
    // Nor does any of them send the browser to another site from a post.
    for (const page of pages) expect(page.headers.location ?? '/').toMatch(/^\/(?!\/)/);
  });
});

describe('the logs', () => {
  it('hold no code, request id, state or cookie', async () => {
    const methods = ['log', 'warn', 'error', 'debug', 'verbose'] as const;
    const spies = methods.map(name =>
      vi.spyOn(Logger.prototype, name).mockImplementation(() => {}),
    );
    const browser = open();
    const state = 'state-not-to-log';
    const location = await begin(browser, app, { state });
    await login(browser, { ...ada, password: 'x' }, location).expect(401);
    const signedIn = await login(browser, ada, location).expect(200);
    const secrets = [
      state,
      received(await follow(browser, signedIn)).code!,
      requestOf(location),
      /author=([^;]+)/.exec(String(signedIn.headers['set-cookie']))![1]!,
    ];
    await login(browser, ada, location).expect(400);
    await browser.get(await begin(browser, app, { state, prompt: 'none' })).expect(303);
    const logged = JSON.stringify(spies.flatMap(spy => spy.mock.calls));
    expect(logged).toContain('login.succeeded');
    for (const secret of secrets) expect(logged).not.toContain(secret);
  });
});
