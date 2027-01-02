import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { addApp, authorizeUrl } from '../../test/apps.js';
import { addEvent, eventsIn } from '../../test/audit.js';
import {
  type Account,
  addAccount,
  type Browser,
  changePassword,
  continuation,
  hiddenFields,
  login,
  openBrowser,
  unescapeHtml,
} from '../../test/browser.js';
import { parseCsv } from '../../test/csv.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { browserWith } from '../../test/logout.js';
import { exchange, firstTokens, newCode, newScene, refresh } from '../../test/token-client.js';
import { AuditLog } from '../audit/audit-log.js';
import { UsersRepository } from '../users/users.repository.js';

const PAGE = '/account/activity';
const EXPORT = `${PAGE}/export`;
const NEW_PASSWORD = 'a brand new passphrase';
const WRONG = { password: 'not the password' };
const TO_FIELD = '<input type="hidden" name="to" value="activity">';

let server: TestServer;
/** The administrator who does things to the others. */
let ada: Account;
let admin: Browser;
const ADMIN_ADDRESS = '10.99.1.1';

beforeAll(async () => {
  server = await startServer();
  ada = await addAccount(server, { isAdmin: true, name: 'Ada Lovelace' });
  admin = openBrowser(server).set('x-forwarded-for', ADMIN_ADDRESS);
  await login(admin, ada).expect(303);
});
afterAll(() => server.close());

const open = () => openBrowser(server);
async function signedIn(options?: Parameters<typeof addAccount>[1]) {
  const account = await addAccount(server, options);
  const browser = open();
  await login(browser, account).expect(303);
  return { account, browser };
}
const sidsOf = async ({ id }: { id: string }): Promise<string[]> =>
  (
    await server.pool.query<{ sid: string }>('SELECT sid FROM sso_sessions WHERE user_id = $1', [
      id,
    ])
  ).rows.map(({ sid }) => sid);

const byAdmin = (path: string, form: object = {}) =>
  admin.post(`/console/users${path}`).type('form').send(form);
const passwordIn = (html: string): string =>
  /id="temporary-password">([a-z-]+)</.exec(html)?.[1] ?? expect.unreachable('no password');
const settled = () => server.app.get(AuditLog).settled();

const textOf = (html: string): string =>
  unescapeHtml(html.replace(/<[^>]*>/g, ' '))
    .replace(/\s+/g, ' ')
    .trim();
const pageOf = async (browser: Browser, query = ''): Promise<string> => {
  await settled();
  return (await browser.get(PAGE + query).expect(200)).text;
};
/** What each event says, and its address. */
const rowsIn = (html: string): [what: string, address: string][] =>
  [...html.matchAll(/<td data-label="What"[^>]*>([^]*?)<\/td>\s*<td [^>]*>([^]*?)<\/td>/g)].map(
    ([, what, address]) => [textOf(what!), textOf(address!)],
  );
const fileOf = async (browser: Browser, path = EXPORT, form: object = {}): Promise<string> => {
  await settled();
  const answer = await browser
    .post(path)
    .set('origin', server.url)
    .type('form')
    .send(form)
    .expect(200);
  expect(answer.headers['content-type']).toBe('text/csv; charset=utf-8');
  return answer.text.replace('\uFEFF', '');
};
/** Every event about somebody, past the server. The newest first, like the page and the file. */
const idsAbout = async ({ id }: { id: string }): Promise<string[]> =>
  (await eventsIn(server.pool))
    .filter(({ user_id }) => user_id === id)
    .map(event => event.id)
    .reverse();

describe('the activity of a user', () => {
  it('says what they did, and what somebody did with their email', async () => {
    const grace = await addAccount(server, { name: 'Grace' });
    const browser = open().set('x-forwarded-for', '10.0.0.9');
    await login(open(), { ...grace, ...WRONG })
      .set('x-forwarded-for', '203.0.113.7')
      .expect(401);
    await settled();
    await login(browser, grace).expect(303);
    const app = await addApp(server, { name: 'Facturación <b>' });
    const { headers } = await browser.get(authorizeUrl(app)).expect(303);
    await browser.get(headers.location!).expect(303);
    await browser.get('/console/users').expect(403);
    await fileOf(browser);
    await browser.post('/logout').expect(200);
    await login(browser, grace).expect(303);
    const html = await pageOf(browser);
    expect(rowsIn(html)).toEqual([
      ['Signed in', '10.0.0.9'],
      ['Signed out', '10.0.0.9'],
      ['You exported your activity', '10.0.0.9'],
      ['You were refused a page of the console', '10.0.0.9'],
      ['Signed in to Facturación <b>', '10.0.0.9'],
      ['Signed in', '10.0.0.9'],
      ['Failed sign-in: wrong password', '203.0.113.7'],
    ]);
    expect(html).not.toContain('<b>');
    expect(html).toContain(grace.email);
    expect(html).toContain('Something you do not recognize? Tell your administrator.');
    expect(html).toContain('<form method="post" action="/logout">');
    const { at } = (await eventsIn(server.pool)).find(one => one.user_id === grace.id)!;
    const [date, time] = at.toISOString().split(/[T.]/);
    expect(html).toContain(`<time datetime="${at.toISOString()}">${date} ${time}</time>`);
  });

  it('never says which administrator did something, nor from where, in the page and in the file', async () => {
    const email = `${randomUUID()}@example.com`;
    const created = await byAdmin('', { name: 'Grace', email }).expect(201);
    const user = (await server.app.get(UsersRepository).findByEmail(email))!;
    const first = open();
    await login(first, { email, password: passwordIn(created.text) }).expect(303);
    await changePassword(first, NEW_PASSWORD).expect(303);
    const path = `/${user.id}`;
    for (const value of ['grant', 'revoke']) {
      await byAdmin(`${path}/auditor`, { auditor: value }).expect(303);
      await byAdmin(`${path}/admin`, { admin: value }).expect(303);
    }
    await byAdmin(`${path}/end-sessions`).expect(303);
    await byAdmin(`${path}/disable`).expect(303);
    await byAdmin(`${path}/enable`).expect(303);
    await byAdmin(`${path}/enable`).expect(303);
    const reset = await byAdmin(`${path}/reset-password`, { confirm: 'yes' }).expect(200);
    const browser = open().set('x-forwarded-for', '10.0.0.9');
    await login(browser, { email, password: passwordIn(reset.text) }).expect(303);
    await changePassword(browser, 'another new passphrase').expect(303);

    const html = await pageOf(browser);
    expect(rowsIn(html).slice(0, -4)).toEqual([
      ['Signed in', '10.0.0.9'],
      ['You chose a new password', '10.0.0.9'],
      ['Signed in', '10.0.0.9'],
      ['An administrator reset your password', '-'],
      ['An administrator enabled your account (nothing changed)', '-'],
      ['An administrator enabled your account', '-'],
      ['An administrator disabled your account', '-'],
      ['An administrator closed your sessions', '-'],
      ['An administrator removed you as an administrator', '-'],
      ['An administrator removed you as an auditor', '-'],
      ['An administrator made you an administrator', '-'],
      ['An administrator made you an auditor', '-'],
    ]);
    expect(rowsIn(html).at(-1)).toEqual(['An administrator created your account', '-']);

    const file = await fileOf(browser);
    const rows = parseCsv(file);
    expect(rows).toHaveLength(16);
    expect(rows.map(({ details }) => details).join('')).toBe('');
    const theirs = rows.filter(({ action }) => action!.startsWith('user.'));
    expect(theirs).toHaveLength(10);
    for (const row of theirs) {
      const { actor_id, actor_name, sid, ip, user_id } = row;
      expect([actor_id, actor_name, sid, ip, user_id]).toEqual(['', '', '', '', user.id]);
    }
    const sids = await sidsOf(ada);
    expect(sids).toHaveLength(1);
    for (const body of [html, file]) {
      for (const secret of [ada.name, ada.id, ada.email, ...sids, ADMIN_ADDRESS]) {
        expect(body).not.toContain(secret);
      }
    }
  });

  it('says nothing of who signed in on their browser after them', async () => {
    const { account: grace, browser } = await signedIn({ name: 'Grace' });
    const bob = await addAccount(server, { name: 'Bob Somebody' });
    await login(browser, bob).set('x-forwarded-for', '10.99.3.3').expect(303);
    const sids = await sidsOf(bob);
    const own = open();
    await login(own, grace).expect(303);
    const html = await pageOf(own);
    expect(rowsIn(html)[1]).toEqual(['Signed out: somebody else signed in on that browser', '-']);
    const file = await fileOf(own);
    expect(parseCsv(file)[1]).toMatchObject({ action: 'logout', sid: '', ip: '', actor_id: '' });
    for (const body of [html, file]) {
      for (const secret of [bob.name, bob.id, bob.email, ...sids, '10.99.3.3']) {
        expect(body).not.toContain(secret);
      }
    }
  });

  it('does not say from where a session was ended that had expired', async () => {
    const { account: grace, browser } = await signedIn();
    const [sid] = await sidsOf(grace);
    await server.pool.query('UPDATE sso_sessions SET expires_at = 1 WHERE sid = $1', [sid]);
    await browser.post('/logout').set('x-forwarded-for', '10.99.4.4').expect(200);
    const own = open();
    await login(own, grace).expect(303);
    const html = await pageOf(own);
    expect(rowsIn(html)[1]).toEqual(['Signed out of a session that had expired', '-']);
    const file = await fileOf(own);
    expect(parseCsv(file)[1]).toMatchObject({ action: 'logout', sid: '', ip: '', actor_id: '' });
    for (const body of [html, file]) expect(body).not.toContain('10.99.4.4');
  });

  it('does not give the address of the server of an app', async () => {
    const scene = await newScene(server);
    const code = await newCode(server, scene);
    await exchange(server, scene, code).expect(200);
    await exchange(server, scene, code).expect(400);
    const { refresh_token } = await firstTokens(server, scene);
    await refresh(server, scene, refresh_token).expect(200);
    await refresh(server, scene, refresh_token).expect(400);
    await settled();
    const { userId } = scene.grant;
    const addresses = (await eventsIn(server.pool))
      .filter(({ user_id, action }) => user_id === userId && action !== 'login.succeeded')
      .map(({ ip }) => ip!);
    expect(addresses).toEqual([
      expect.stringMatching(/^10\.2\./),
      expect.stringMatching(/^10\.2\./),
    ]);
    const browser = browserWith(server, scene.cookieValue);
    const html = await pageOf(browser);
    expect(rowsIn(html).slice(0, 2)).toEqual([
      ['A refresh token for App was used twice', '-'],
      ['A sign-in code for App was used twice', '-'],
    ]);
    const file = await fileOf(browser);
    for (const address of addresses) {
      expect(html).not.toContain(address);
      expect(file).not.toContain(address);
    }
  });

  it('is never that of somebody else, whatever the request says', async () => {
    const [grace, bob] = [await signedIn({ name: 'Grace' }), await signedIn({ name: 'Bob' })];
    for (const [me, other] of [
      [grace, bob],
      [bob, grace],
    ] as const) {
      const { id, email } = other.account;
      const others = { user: id, userId: id, user_id: id, ownOf: id, actor: id, email };
      const query = `?${new URLSearchParams(others).toString()}`;
      const sent = (path: string, as: 'get' | 'post') =>
        me.browser[as](path).set({ 'x-user': id, 'x-forwarded-user': email });
      await settled();
      const html = (await sent(PAGE + query, 'get').expect(200)).text;
      expect(rowsIn(html)).toHaveLength((await idsAbout(me.account)).length);
      const expected = await idsAbout(me.account);
      const answer = await sent(EXPORT + query, 'post')
        .type('form')
        .send(others)
        .expect(200);
      const rows = parseCsv(answer.text.replace('\uFEFF', ''));
      expect(rows.map(row => row.id)).toEqual(expected);
      expect(new Set(rows.map(({ user_id }) => user_id))).toEqual(new Set([me.account.id]));
      for (const body of [html, answer.text]) {
        for (const secret of [id, email, other.account.name, ...(await sidsOf(other.account))]) {
          expect(body).not.toContain(secret);
        }
      }
    }
  });

  it('does not say to a former administrator what they did to others', async () => {
    const { account: former, browser } = await signedIn({ isAdmin: true, name: 'Former' });
    const target = await addAccount(server, { name: 'Target Person' });
    await browser.post(`/console/users/${target.id}/disable`).expect(303);
    await browser.post('/console/audit/export').type('form').expect(200);
    await byAdmin(`/${former.id}/admin`, { admin: 'revoke' }).expect(303);
    await browser.get('/console/audit').expect(403);
    const html = await pageOf(browser);
    expect(rowsIn(html).map(([what]) => what)).toEqual([
      'You were refused a page of the console',
      'An administrator removed you as an administrator',
      'Signed in',
    ]);
    const file = await fileOf(browser);
    expect(parseCsv(file)).toHaveLength(3);
    for (const body of [html, file]) {
      for (const secret of [target.id, target.name, target.email, 'user.disable']) {
        expect(body).not.toContain(secret);
      }
    }
  });

  it('goes on with the older ones', async () => {
    const { account, browser } = await signedIn();
    for (let i = 0; i < 60; i++) {
      await addEvent(server.pool, { user_id: account.id, ip: `10.50.0.${i}` });
      await addEvent(server.pool, { user_id: ada.id, ip: '10.60.0.1' });
    }
    const first = await pageOf(browser);
    const addresses = rowsIn(first).map(([, address]) => address);
    expect(addresses).toEqual(Array.from({ length: 50 }, (_, i) => `10.50.0.${59 - i}`));
    const older = /<a class="button secondary" href="([^"]*)">Older</.exec(first)![1]!;
    expect(unescapeHtml(older)).toMatch(/^\/account\/activity\?before=\d+$/);
    await addEvent(server.pool, { user_id: account.id });
    const second = (await browser.get(unescapeHtml(older)).expect(200)).text;
    expect(rowsIn(second)).toHaveLength(11);
    expect(rowsIn(second)[0]).toEqual(['Signed in', '10.50.0.9']);
    expect(second).not.toMatch(/>Older<|10\.60\.0\.1/);
  });

  it.each(['x', '9223372036854775808', '1&before=2'])(
    'does not go on from what is no event: %s',
    async before => {
      const { browser } = await signedIn();
      const { text } = await browser.get(`${PAGE}?before=${before}`).expect(400);
      expect(text).toContain('Bad request');
    },
  );

  it('says so when there is none', async () => {
    const { account, browser } = await signedIn();
    const [id] = await idsAbout(account);
    const html = (await browser.get(`${PAGE}?before=${id}`).expect(200)).text;
    expect(html).toContain('No events.');
    expect(html).not.toContain('<table');
  });
});

describe('the page', () => {
  it('leads back to the console only who may open it', async () => {
    const back = '<a href="/console">Back to the console</a>';
    expect((await pageOf(admin)).includes(back)).toBe(true);
    const { browser: auditor } = await signedIn({ isAuditor: true });
    expect((await pageOf(auditor)).includes(back)).toBe(true);
    const { browser: user } = await signedIn();
    expect(await pageOf(user)).not.toContain('/console');
  });

  it('sends nobody to the administrator who is one', async () => {
    const line = 'Tell your administrator';
    expect(await pageOf(admin)).not.toContain(line);
    for (const roles of [{}, { isAuditor: true }]) {
      expect(await pageOf((await signedIn(roles)).browser)).toContain(line);
    }
  });

  it('is linked from the console, for each role, and not as a part of it', async () => {
    const link = `<a href="${PAGE}" hx-boost="false">My activity</a>`;
    const { browser: auditor } = await signedIn({ isAuditor: true });
    for (const browser of [admin, auditor]) {
      expect((await browser.get('/console/users').expect(200)).text).toContain(link);
    }
  });

  it('is linked from the page that says that one is signed in', async () => {
    const { browser } = await signedIn();
    const { text } = await browser.get('/login').expect(200, /You are signed in/);
    expect(text).toContain(`<a href="${PAGE}">My activity</a>`);
    expect(text).toContain('<a href="/end-session">Sign out</a>');
  });

  it('is kept by no cache, and says to no other site where it was', async () => {
    const { browser } = await signedIn();
    for (const answer of [await browser.get(PAGE), await browser.post(EXPORT)]) {
      expect(answer.status).toBe(200);
      expect(answer.headers).toMatchObject({
        'cache-control': 'no-store',
        'referrer-policy': 'same-origin',
        'x-content-type-options': 'nosniff',
        'content-security-policy': expect.stringContaining("frame-ancestors 'none'"),
      });
    }
  });

  it('answers one session as often as the other pages, and its budget is not theirs', async () => {
    const { browser } = await signedIn();
    const ask = async () => (await browser.get(PAGE).set('x-forwarded-for', '10.4.7.1')).status;
    for (let turn = 0; turn < 6; turn++) {
      const all = await Promise.all(Array.from({ length: 100 }, ask));
      expect(new Set(all)).toEqual(new Set([200]));
    }
    expect(await ask()).toBe(429);
    await browser.get('/login').set('x-forwarded-for', '10.4.7.1').expect(200);
    await browser.get(PAGE).expect(200); // from another address
  });
});

describe('the export of one’s own activity', () => {
  it('leaves one event, of the person and about them', async () => {
    const { account, browser } = await signedIn();
    const [last] = await idsAbout(account);
    const earlier = (await eventsIn(server.pool)).length;
    expect(parseCsv(await fileOf(browser)).map(({ id }) => id)).toEqual([last]);
    const [event, ...others] = (await eventsIn(server.pool)).slice(earlier);
    expect(others).toEqual([]);
    expect(event).toMatchObject({
      ...{ action: 'audit.exported', actor_id: account.id, user_id: account.id },
      ...{ sid: (await sidsOf(account))[0], details: { filters: { own: true }, last } },
    });
  });

  it('is a form of ours, and one of another site gets nothing', async () => {
    const { browser } = await signedIn();
    expect(await pageOf(browser)).toContain(`<form method="post" action="${EXPORT}">`);
    const earlier = (await eventsIn(server.pool)).length;
    const answer = await browser.post(EXPORT).set('origin', 'https://evil.example').expect(403);
    expect(answer.text).toContain('Request refused');
    await open().post(EXPORT).expect(401);
    expect(await eventsIn(server.pool)).toHaveLength(earlier);
  });

  it('has an address that leads back to the page', async () => {
    const { browser } = await signedIn();
    await browser.get(EXPORT).expect(303).expect('location', PAGE);
  });

  it('is taken ten times a minute by one user, from any address and with any session', async () => {
    const { account, browser } = await signedIn();
    const second = open();
    await login(second, account).expect(303);
    const from = (who: Browser, address: string) =>
      who.post(EXPORT).type('form').set('x-forwarded-for', address);
    for (let i = 0; i < 10; i++) await from(i % 2 ? browser : second, `10.8.1.${i}`).expect(200);
    const earlier = (await eventsIn(server.pool)).length;
    await from(browser, '10.8.1.0').expect(429);
    await from(browser, '10.8.2.1').expect(429);
    await from(second, '10.8.2.2').expect(429);
    const other = { user: ada.id, userId: ada.id, 'x-user': ada.id };
    await from(browser, '10.8.2.3').set('x-user', ada.id).query(other).send(other).expect(429);
    await settled();
    expect(await eventsIn(server.pool)).toHaveLength(earlier);
  });

  it('takes nothing from anybody else at that address, nor do requests without a session', async () => {
    const { browser } = await signedIn();
    const { browser: another } = await signedIn();
    const { browser: auditor } = await signedIn({ isAuditor: true });
    const from = (who: Browser, path: string) =>
      who.post(path).type('form').set('x-forwarded-for', '10.8.0.9');
    for (let i = 0; i < 10; i++) await from(browser, EXPORT).expect(200);
    await from(browser, EXPORT).expect(429);
    for (let i = 0; i < 20; i++) await from(open(), EXPORT).expect(401);
    for (let i = 0; i < 10; i++) await from(auditor, '/console/audit/export').expect(200);
    await from(auditor, '/console/audit/export').expect(429);
    await from(auditor, EXPORT).expect(200); // nor does the one of the console take from this one
    await from(another, EXPORT).expect(200);
  });
});

describe('who may not open it', () => {
  const expectClosed = async (browser: Browser): Promise<void> => {
    await browser.get(PAGE).expect(303).expect('location', '/login?to=activity');
    await browser.head(PAGE).expect(303).expect('location', '/login?to=activity');
    await browser.post(EXPORT).expect(401);
  };

  it('is nobody, or a session that only replaces a temporary password', async () => {
    await expectClosed(open());
    const account = await addAccount(server, { mustChangePassword: true });
    const browser = open();
    await login(browser, account).expect(303);
    await expectClosed(browser);
  });

  it('is a disabled user, from that moment on', async () => {
    const { account, browser } = await signedIn();
    await browser.get(PAGE).expect(200);
    await server.app.get(UsersRepository).setDisabled(account.id, true);
    await expectClosed(browser);
  });
});

describe('the way through the login', () => {
  it('leads back to the page, also after a wrong password', async () => {
    const account = await addAccount(server);
    const browser = open();
    const { headers } = await browser.get(`${PAGE}?before=5`).expect(303);
    const form = await browser.get(headers.location!).expect(200);
    expect(form.text).toContain(TO_FIELD);
    const again = await login(browser, { ...account, ...WRONG }, hiddenFields(form)).expect(401);
    expect(again.text).toContain(TO_FIELD);
    await login(browser, account, hiddenFields(again)).expect(303).expect('location', PAGE);
    await browser.get(PAGE).expect(200);
  });

  it('leads there when a temporary password had to be changed first', async () => {
    const account = await addAccount(server, { mustChangePassword: true });
    const browser = open();
    const { headers } = await login(browser, account, { to: 'activity' }).expect(303);
    expect(headers.location).toBe('/login/password?to=activity');
    const form = await browser.get(headers.location!).expect(200);
    expect(form.text).toContain(TO_FIELD);
    const again = await changePassword(browser, 'short', hiddenFields(form)).expect(400);
    expect(again.text).toContain(TO_FIELD);
    await changePassword(browser, NEW_PASSWORD, hiddenFields(again))
      .expect(303)
      .expect('location', PAGE);
    await browser.get(PAGE).expect(200);
  });

  it('is not lost when the session for the new password has ended', async () => {
    const browser = open();
    const login = '/login?to=activity';
    await browser.get('/login/password?to=activity').expect(303).expect('location', login);
    await changePassword(browser, NEW_PASSWORD, { to: 'activity' })
      .expect(303)
      .expect('location', login);
  });

  it.each([{}, { isAuditor: true }, { isAdmin: true }])(
    'is short for who is signed in: %j',
    async roles => {
      const { account, browser } = await signedIn(roles);
      await browser.get('/login?to=activity').expect(303).expect('location', PAGE);
      await login(browser, account, { to: 'activity' }).expect('location', PAGE);
    },
  );

  it.each([
    ['another site', 'https://evil.example'],
    ['another site without a scheme', '//evil.example'],
    ['a path', PAGE],
    ['another word', 'console'],
    ['other letters', 'Activity'],
    ['more than the word', 'activity/../../x'],
    ['nothing', ''],
    ['markup', '"><script>'],
    ['two other words', ['https://evil.example', '//evil.example']],
  ])('has one word, and %s is as if there was none', async (_, to) => {
    const query = [to]
      .flat()
      .map(value => `to=${encodeURIComponent(value)}`)
      .join('&');
    const address = `/login?${query}`;
    const form = await open().get(address).expect(200);
    expect(form.text).not.toMatch(/name="to"|evil|<script/);
    const { account, browser } = await signedIn();
    await browser.get(address).expect(200, /You are signed in/);
    const again = await login(open(), { ...account, ...WRONG }, { to }).expect(401);
    expect(again.text).not.toMatch(/name="to"|evil|<script/);
    await login(browser, account, { to }).expect(303).expect('location', '/login');
    const temporary = await addAccount(server, { mustChangePassword: true });
    const other = open();
    await login(other, temporary, { to }).expect('location', '/login/password');
    await other.get(`/login/password?${query}`).expect(200, /^(?![^]*name="to")/);
    await changePassword(other, NEW_PASSWORD, { to }).expect('location', '/login');
  });

  it.each([
    ['twice', ['activity', 'activity']],
    ['beside another one', ['https://evil.example', 'activity']],
  ])('has the word %s, and it counts once', async (_, to) => {
    const query = to.map(value => `to=${encodeURIComponent(value)}`).join('&');
    const form = await open().get(`/login?${query}`).expect(200);
    expect(form.text.split('name="to"')).toHaveLength(2);
    expect(form.text).not.toContain('evil');
    const { account, browser } = await signedIn();
    await browser.get(`/login?${query}`).expect(303).expect('location', PAGE);
    await login(browser, account, { to }).expect('location', PAGE);
    const temporary = await addAccount(server, { mustChangePassword: true });
    await login(open(), temporary, { to }).expect('location', '/login/password?to=activity');
  });

  it('means nothing in a login for an app', async () => {
    const app = await addApp(server);
    const browser = open();
    const begin = async () =>
      String((await browser.get(authorizeUrl(app)).expect(303)).headers.location);
    const address = `${await begin()}&to=activity`;
    const form = await browser.get(address).expect(200);
    expect(form.text).not.toContain('name="to"');
    const { request } = hiddenFields(form);
    const hidden = { request, to: 'activity' };
    const account = await addAccount(server, { mustChangePassword: true });
    const failed = await login(browser, { ...account, ...WRONG }, hidden).expect(401);
    expect(failed.text).not.toContain('name="to"');
    const next = (await login(browser, account, hidden).expect(303)).headers.location!;
    expect(next).toBe(`/login/password?request=${request}`);
    const change = await browser.get(`${next}&to=activity`).expect(200);
    expect(change.text).not.toContain('name="to"');
    const done = await changePassword(browser, NEW_PASSWORD, hidden).expect(200);
    const back = continuation(done);
    expect(back).toBe(`/login?request=${request}`);
    await browser
      .get(`${back}&to=activity`)
      .expect(303)
      .expect('location', /\?code=/);
  });
});
