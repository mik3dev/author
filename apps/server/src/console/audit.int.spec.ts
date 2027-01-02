import { randomUUID } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { addApp, appInput, authorizeUrl, CALLBACK, editApp } from '../../test/apps.js';
import { addEvent, type EventRow } from '../../test/audit.js';
import {
  type Account,
  addAccount,
  type Browser,
  hiddenFields,
  login,
  openBrowser,
  unescapeHtml,
} from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { exchange, firstTokens, newCode, newScene, refresh } from '../../test/token-client.js';
import { ACTIVITY } from '../account/paths.js';
import { AppsService, settingsDigest } from '../apps/apps.service.js';
import { AuditLog } from '../audit/audit-log.js';

const PAGE = '/console/audit';
const XSS = '<script>alert(1)</script>';
const ADDRESS = '10.9.8.7';

let server: TestServer;
let ada: Account;
let admin: Browser;
let eve: Account;
let auditor: Browser;

beforeAll(async () => {
  server = await startServer();
  ada = await addAccount(server, { isAdmin: true, name: 'Ada Lovelace' });
  admin = openBrowser(server).set('x-forwarded-for', ADDRESS);
  await login(admin, ada).expect(303);
  eve = await addAccount(server, { isAuditor: true, name: 'Eve' });
  auditor = openBrowser(server);
  await login(auditor, eve).expect(303);
});
afterAll(() => server.close());

const search = (params: Record<string, string> = {}): string =>
  `${PAGE}?${new URLSearchParams(params).toString()}`;
const open = async (path: string, status = 200): Promise<string> =>
  (await auditor.get(path).expect(status)).text;

/** What a person reads in a piece of a page. */
const textOf = (html: string): string =>
  unescapeHtml(html.replaceAll('<wbr>', '').replace(/<[^>]*>/g, ' '))
    .replace(/\s+/g, ' ')
    .trim();
/** The cells of each event, by the head of their column. */
const rowsOf = (html: string): Record<string, string>[] =>
  [...html.matchAll(/<tr id="event-[^]*?<\/tr>/g)].map(([row]) =>
    Object.fromEntries(
      [...row.matchAll(/<td data-label="([^"]*)"[^>]*>([^]*?)<\/td>/g)].map(([, name, cell]) => [
        name,
        textOf(cell!),
      ]),
    ),
  );
const rowsAt = async (params: Record<string, string>) => rowsOf(await open(search(params)));
/** What is chosen in a list of the form. */
const chosen = (html: string, name: string): string[] => {
  const list = new RegExp(`<select id="${name}"[^]*?</select>`).exec(html)![0];
  return [...list.matchAll(/<option value="[^"]*" selected>([^<]*)</g)].map(([, text]) =>
    unescapeHtml(text!),
  );
};
const typedIn = (html: string, name: string): string | undefined =>
  new RegExp(`<input id="${name}"[^>]* value="([^"]*)"`).exec(html)?.[1];
/** An event past the server, of an app that nobody else has. */
const addOwn = async (fields: Partial<Omit<EventRow, 'id'>>) => {
  const app = randomUUID();
  const event = await addEvent(server.pool, { client_id: app, ...fields });
  return { app, event, row: async () => (await rowsAt({ app }))[0]! };
};

describe('the audit page answers', () => {
  it('who did what', async () => {
    const grace = await addAccount(server, { name: 'Grace Hopper' });
    await admin
      .post(`/console/users/${grace.id}/reset-password`)
      .type('form')
      .send({ confirm: 'yes' })
      .expect(200);
    expect(await rowsAt({ user: grace.id })).toEqual([
      {
        'Time (UTC)': expect.stringMatching(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/),
        Who: `Ada Lovelace ${ada.email}`,
        What: `Reset a password user.reset-password of Grace Hopper (${grace.email})`,
        ...{ App: '-', Address: ADDRESS, Result: 'OK' },
      },
    ]);
  });

  it('who signed in to which app and when', async () => {
    const grace = await addAccount(server, { name: 'Grace Hopper' });
    const app = await addApp(server, { name: 'Facturación' });
    const browser = openBrowser(server).set('x-forwarded-for', '10.0.0.9');
    await login(browser, grace).expect(303);
    const { headers } = await browser.get(authorizeUrl(app)).expect(303);
    await browser.get(headers.location!).expect(303);
    const html = await open(search({ app: app.clientId, action: 'app.sign-in' }));
    expect(rowsOf(html)).toEqual([
      {
        'Time (UTC)': expect.any(String),
        Who: `Grace Hopper ${grace.email}`,
        What: 'Signed in to an app app.sign-in',
        ...{ App: 'Facturación', Address: '10.0.0.9', Result: 'OK' },
      },
    ]);
    const { at } = (
      await server.pool.query<EventRow>(
        `SELECT at FROM audit_events WHERE action = 'app.sign-in' AND user_id = $1`,
        [grace.id],
      )
    ).rows[0]!;
    const [date, time] = at.toISOString().split(/[T.]/);
    expect(html).toContain(`<time datetime="${at.toISOString()}">${date} ${time}</time>`);
  });

  // In a narrow column: `ada@example.` and `com`, and not `ada@example.c` and `om`.
  it('lets an email and an action break where they have a sign', async () => {
    const grace = await addAccount(server, { name: 'Grace <b>' });
    await admin
      .post(`/console/users/${grace.id}/reset-password`)
      .type('form')
      .send({ confirm: 'yes' })
      .expect(200);
    const html = await open(search({ user: grace.id }));
    const broken = (text: string): string => text.replace(/[@.]/g, '$&<wbr>');
    expect(html).toContain(`<span class="hint">${broken(ada.email)}</span>`);
    expect(html).toContain('<code>user.<wbr>reset-password</code>');
    expect(html).toContain(`<li>of Grace &lt;b&gt; (${broken(grace.email)})</li>`);
  });

  it('what an administrator changed', async () => {
    const app = await addApp(server, { name: 'Facturación' });
    await admin
      .post(`/console/apps/${app.clientId}`)
      .type('form')
      .send({
        ...{ name: 'Facturación', type: 'web', refreshEnabled: 'on', extraScopes: '' },
        ...{ redirectUris: 'https://fact.example.com/cb', postLogoutRedirectUris: '' },
        ...{ audience: '', settings: settingsDigest(app) },
      })
      .expect(303);
    const [changed] = await rowsAt({ app: app.clientId, action: 'app.update' });
    expect(changed).toMatchObject({
      Who: `Ada Lovelace ${ada.email}`,
      App: 'Facturación',
      What:
        'Changed an app app.update Redirect URIs: added https://fact.example.com/cb ' +
        `Redirect URIs: removed ${CALLBACK}`,
    });
  });
});

describe('a search', () => {
  it('has each filter from its address, and the form shows it', async () => {
    const app = await addApp(server, { name: 'Notes' });
    const at = new Date('2026-03-04T23:59:59Z');
    await addEvent(server.pool, {
      ...{ action: 'logout', actor_id: eve.id, user_id: eve.id, at },
      ...{ client_id: app.clientId, app_name: 'Notes' },
    });
    const cases: [Record<string, string>, (html: string) => unknown, unknown][] = [
      [{ user: eve.id }, html => chosen(html, 'user'), [`Eve (${eve.email})`]],
      [{ app: app.clientId }, html => chosen(html, 'app'), [`Notes (${app.clientId})`]],
      [{ action: 'logout' }, html => chosen(html, 'action'), ['Signed out']],
      [{ from: '2026-03-04' }, html => typedIn(html, 'from'), '2026-03-04'],
      [{ to: '2026-03-04' }, html => typedIn(html, 'to'), '2026-03-04'],
    ];
    const day = '2026-03-04 23:59:59';
    for (const [params, shown, expected] of cases) {
      const html = await open(search(params));
      expect(shown(html), JSON.stringify(params)).toEqual(expected);
      expect(rowsOf(html).map(row => row['Time (UTC)'])).toContain(day);
    }
    const all = Object.assign({}, ...cases.map(([params]) => params)) as Record<string, string>;
    expect(await rowsAt(all)).toMatchObject([{ 'Time (UTC)': day, App: 'Notes' }]);
    expect(await rowsAt({ ...all, from: '2026-03-05', to: '2026-03-05' })).toEqual([]);
    expect(await rowsAt({ ...all, action: 'keys.rotated' })).toEqual([]);
  });

  it('without filters has every event, and nothing chosen', async () => {
    const html = await open(`${PAGE}?user=&app=&action=&from=&to=`);
    expect(rowsOf(html).length).toBeGreaterThan(5);
    for (const name of ['user', 'app', 'action']) expect(chosen(html, name)).toEqual([]);
  });

  it.each([
    ['user=x', 'user'],
    [`user=${randomUUID()}&user=${randomUUID()}`, 'user'],
    [`user[]=${randomUUID()}`, 'user'],
    [`user[a]=${randomUUID()}`, 'user'],
    ['app=x', 'app'],
    ['action=x', 'action'],
    ['from=2027-02-30', 'from'],
    ['to=x', 'to'],
    ['from=2027-01-02&to=2027-01-01', 'to'],
  ])('that is wrong is a 400 with its field marked, and no events: %s', async (query, field) => {
    const html = await open(`${PAGE}?${query}`, 400);
    expect(html).toMatch(new RegExp(`id="${field}"[^>]*aria-invalid="true"`));
    expect(html).toContain(`id="${field}-error"`);
    expect(html).toContain(`<a href="#${field}">`);
    expect(html.match(/aria-invalid/g)).toHaveLength(1);
    expect(rowsOf(html)).toEqual([]);
    expect(html).not.toMatch(/<table|No events match|Older/);
  });

  it('shows what was typed as text', async () => {
    const html = await open(search({ from: `">${XSS}` }), 400);
    expect(html).not.toContain(XSS);
    expect(unescapeHtml(typedIn(html, 'from')!)).toBe(`">${XSS}`);
  });

  // An empty date input would make the next search one of all dates.
  it.each([
    ['from=2027-02-30', 'from', '2027-02-30'],
    ['from=2027-01-02&to=2027-01-01', 'to', '2027-01-01'],
  ])('leaves a wrong date where a browser shows it: %s', async (query, field, typed) => {
    const html = await open(`${PAGE}?${query}`, 400);
    const [input] = new RegExp(`<input id="${field}"[^>]*>`).exec(html)!;
    expect(input).toContain('type="text"');
    expect(typedIn(html, field)).toBe(typed);
    expect(html.match(/type="date"/g)).toHaveLength(1);
  });

  it('lets the browser refuse half a date, which it would send as none', async () => {
    expect(await open(PAGE)).not.toContain('novalidate');
  });

  it('has the filters that come after a thousand parameters', async () => {
    const many = 'a&'.repeat(1001);
    await open(`${PAGE}?${many}user=x`, 400);
    await open(`${PAGE}?${many}before=x`, 400);
    const { app } = await addOwn({});
    expect(rowsOf(await open(`${PAGE}?${many}app=${app}`))).toHaveLength(1);
  });

  it('that finds nothing says so', async () => {
    const html = await open(search({ action: 'keys.rotated' }));
    expect(html).toContain('No events match.');
    expect(html).not.toMatch(/<table|Older/);
  });

  it('goes on with the older ones, and keeps its filters', async () => {
    const app = randomUUID();
    for (let i = 0; i < 51; i++) await addEvent(server.pool, { client_id: app, ip: `i${i}` });
    const first = await open(search({ app, to: '2999-12-31' }));
    const older = unescapeHtml(/<a [^>]*href="([^"]*)"[^>]*>Older</.exec(first)![1]!);
    expect(older).toMatch(new RegExp(`^${PAGE}\\?app=${app}&to=2999-12-31&before=\\d+$`));
    await addEvent(server.pool, { client_id: app });
    const last = await open(older);
    expect(rowsOf(first).map(({ Address }) => Address)).toEqual(
      Array.from({ length: 50 }, (_, i) => `i${50 - i}`),
    );
    expect(rowsOf(last).map(({ Address }) => Address)).toEqual(['i0']);
    expect(last).not.toContain('Older');
  });

  it.each(['x', '9223372036854775808', '1&before=2'])(
    'does not go on from what is no event: %s',
    async before => {
      expect(await open(`${PAGE}?before=${before}`, 400)).toContain('Bad request');
    },
  );
});

describe('an event', () => {
  it('tells two people of one name apart by their email', async () => {
    const [one, two] = [await addAccount(server), await addAccount(server)];
    const { row } = await addOwn({ actor_id: one.id, user_id: two.id, action: 'user.disable' });
    expect(await row()).toMatchObject({
      Who: `Ada ${one.email}`,
      What: `Disabled a user user.disable of Ada (${two.email})`,
    });
    const html = await open(PAGE);
    for (const { email } of [one, two]) expect(html).toContain(`>Ada (${email})</option>`);
  });

  it('shows names as text, wherever they come from', async () => {
    const user = await addAccount(server, { name: XSS });
    const other = await addAccount(server, { name: XSS });
    const app = await addApp(server, { name: XSS });
    const service = server.app.get(AppsService);
    const { clientId } = app;
    const edited = { ...appInput(), name: `${XSS}2`, redirectUris: ['https://a/<b>'] };
    await editApp(service, clientId, edited);
    await addEvent(server.pool, {
      ...{ actor_id: user.id, user_id: other.id, client_id: clientId, app_name: XSS },
      ...{ action: XSS, outcome: 'failed', reason: XSS, ip: XSS },
    });
    const html = await open(search({ app: clientId }));
    expect(html).not.toContain(XSS);
    expect(html).not.toContain('<b>');
    const [said, edit] = rowsOf(html);
    expect(said).toMatchObject({ App: XSS, Address: XSS, Result: XSS });
    expect(said!.Who).toContain(XSS);
    expect(said!.What).toBe(`${XSS} ${XSS} of ${XSS} (${other.email})`);
    expect(edit!.What).toContain(`Name: ${XSS} → ${XSS}2`);
    expect(chosen(html, 'app')).toEqual([`${XSS}2 (${clientId})`]);
  });

  // Of a public app, whoever asks is the device of the user or a thief: no server of the app.
  it.each(['web', 'public'] as const)('of /token says whose address it is: %s', async type => {
    const scene = await newScene(server, { type });
    const code = await newCode(server, scene);
    await exchange(server, scene, code).expect(200);
    await exchange(server, scene, code).expect(400);
    const { refresh_token } = await firstTokens(server, scene);
    await refresh(server, scene, refresh_token).expect(200);
    await refresh(server, scene, refresh_token).expect(400);
    await server.app.get(AuditLog).settled();
    const rows = await rowsAt({ user: scene.grant.userId });
    const address = expect.stringMatching(/^10\.2\.\d+\.\d+ Who asked \/token$/);
    expect(rows).toMatchObject(
      [
        { What: /refresh\.reused/, Who: '-', Address: address, Result: 'Used twice' },
        { What: /code\.replayed/, Who: '-', Address: address, Result: 'Used twice' },
        { What: 'Signed in login.succeeded' },
      ].map(row => ({ ...row, What: expect.stringMatching(row.What) })),
    );
    expect(rows[2]!.Address).not.toContain('/token');
  });

  it('has the words that the code does not know', async () => {
    const { row } = await addOwn({ action: 'user.rename', outcome: 'failed', reason: 'too_long' });
    expect(await row()).toMatchObject({
      ...{ Who: '-', What: 'user.rename user.rename', Result: 'too_long' },
    });
  });

  it('says that somebody without an account is unknown', async () => {
    const [actor, user] = [randomUUID(), randomUUID()];
    const { row } = await addOwn({ action: 'user.enable', actor_id: actor, user_id: user });
    expect(await row()).toMatchObject({
      Who: `Unknown user ${actor}`,
      What: `Enabled a user user.enable of an unknown user (${user})`,
    });
    const html = await open(search({ user }));
    expect(chosen(html, 'user')).toEqual([`Unknown user (${user})`]);
  });

  it('that was written by hand says so', async () => {
    const { row } = await addOwn({
      ...{ action: 'user.grant-admin', user_id: eve.id },
      details: { recovery: true },
    });
    expect(await row()).toMatchObject({
      Who: 'Somebody with access to the database',
      What: `Made somebody an administrator user.grant-admin of Eve (${eve.email})`,
      Address: '-',
    });
  });

  it('of a change that was none says so', async () => {
    const { clientId } = await addApp(server, { name: 'Notes' });
    const service = server.app.get(AppsService);
    await editApp(service, clientId, appInput({ name: 'Notes' }));
    await admin.post(`/console/apps/${clientId}/enable`).expect(303);
    expect(await rowsAt({ app: clientId })).toMatchObject([
      { What: 'Enabled an app app.enable Nothing changed' },
      { What: 'Changed an app app.update Nothing changed' },
      { What: expect.stringMatching(/^Created an app/) },
    ]);
  });

  it('names nobody when nobody was signed in', async () => {
    await login(openBrowser(server), { email: 'no@example.com', password: 'x' }).expect(401);
    await server.app.get(AuditLog).settled();
    expect((await rowsAt({ action: 'login.failed' }))[0]).toMatchObject({
      ...{ Who: '-', What: 'Sign-in failed login.failed', Result: 'Unknown account' },
    });
  });
});

describe('an export', () => {
  /** What the page says of the exports of somebody new, who makes them with `run`. */
  const saidOf = async (run: (browser: Browser, user: Account) => Promise<unknown>) => {
    const user = await addAccount(server, { isAuditor: true, name: 'Grace Hopper' });
    const browser = openBrowser(server);
    await login(browser, user).expect(303);
    await run(browser, user);
    const html = await open(search({ user: user.id, action: 'audit.exported' }));
    return { user, html, said: rowsOf(html).map(({ What }) => What) };
  };
  const exportAll = (browser: Browser, filters: Record<string, string>) =>
    browser.post(`${PAGE}/export`).type('form').send(filters).expect(200);
  const SAID = 'Exported events audit.exported';

  it('says whether it was of all events or of their own activity', async () => {
    const { said } = await saidOf(async browser => {
      await exportAll(browser, { user: '', app: '', action: '', from: '', to: '' });
      await browser.post(`${ACTIVITY}/export`).type('form').expect(200);
    });
    expect(said).toEqual([`${SAID} Their own activity`, `${SAID} All events`]);
  });

  it('says each filter in the words of the form, and the last day as it was typed', async () => {
    const app = await addApp(server, { name: 'Notes' });
    const day = { from: '2026-03-01', to: '2026-03-31' };
    const { user, said } = await saidOf((browser, { id }) =>
      exportAll(browser, { user: id, app: app.clientId, action: 'logout', ...day }),
    );
    expect(said).toEqual([
      `${SAID} User: Grace Hopper (${user.email}) App: Notes (${app.clientId}) ` +
        'Action: Signed out From (UTC): 2026-03-01 To (UTC): 2026-03-31',
    ]);
  });

  it('has the id of a user and of an app that are not there', async () => {
    const [user, app] = [randomUUID(), randomUUID()];
    const { said } = await saidOf(browser => exportAll(browser, { user, app }));
    expect(said).toEqual([`${SAID} User: ${user} App: ${app}`]);
  });

  it('shows names as text', async () => {
    const other = await addAccount(server, { name: XSS });
    const app = await addApp(server, { name: XSS });
    const { html, said } = await saidOf(browser =>
      exportAll(browser, { user: other.id, app: app.clientId }),
    );
    expect(html).not.toContain(XSS);
    expect(said).toEqual([`${SAID} User: ${XSS} (${other.email}) App: ${XSS} (${app.clientId})`]);
  });

  it.each([
    null,
    {},
    ...[null, 'x', 7, [], ['x'], { own: false }, { country: 'es' }].map(filters => ({ filters })),
    { filters: { user: 7, app: null, action: {}, from: 'x', until: '2027-02-30T00:00:00.000Z' } },
  ])('has no line for what the code does not know: %j', async details => {
    const { row } = await addOwn({ action: 'audit.exported', details });
    expect((await row()).What).toBe(SAID);
  });
});

describe('a deleted app', () => {
  it('stays chosen, and its events have the name that it had', async () => {
    const app = await addApp(server, { name: 'Old notes' });
    await admin
      .post(`/console/apps/${app.clientId}/delete`)
      .type('form')
      .send({ confirm: 'yes' })
      .expect(303);
    const html = await open(search({ app: app.clientId }));
    expect(chosen(html, 'app')).toEqual([`Deleted or unknown app (${app.clientId})`]);
    expect(rowsOf(html)).toMatchObject(
      [
        { App: 'Old notes Deleted', What: /^Deleted an app/ },
        { App: 'Old notes Deleted', What: /^Created an app/ },
      ].map(row => ({ ...row, What: expect.stringMatching(row.What) })),
    );
    // The way to its events, from any of them.
    expect(html).toContain(`href="${PAGE}?app&#x3D;${app.clientId}"`);
  });

  it('without a name may be one that never was', async () => {
    const { app, row } = await addOwn({});
    expect((await row()).App).toBe(`Deleted or unknown app ${app}`);
  });
});

describe('the way to the events', () => {
  it('of a user and of an app is on their page', async () => {
    const app = await addApp(server);
    for (const browser of [admin, auditor]) {
      const user = await browser.get(`/console/users/${eve.id}`).expect(200);
      expect(user.text).toContain(`href="${PAGE}?user=${eve.id}"`);
      const page = await browser.get(`/console/apps/${app.clientId}`).expect(200);
      expect(page.text).toContain(`href="${PAGE}?app=${app.clientId}"`);
    }
  });

  it('is in the menu of every page', async () => {
    for (const browser of [admin, auditor]) {
      expect((await browser.get('/console/users')).text).toContain(`<a href="${PAGE}">Audit</a>`);
      expect((await browser.get(PAGE)).text).toContain(
        `<a href="${PAGE}" aria-current="page">Audit</a>`,
      );
    }
  });
});

describe('the button to export', () => {
  const formIn = (html: string): string | undefined =>
    /<form method="post" action="\/console\/audit\/export"[^]*?<\/form>/.exec(html)?.[0];
  const sentBy = (html: string) => hiddenFields({ text: formIn(html)! });

  it('sends the filters of the search that the page shows, each of them', async () => {
    const none = { user: '', app: '', action: '', from: '', to: '' };
    expect(sentBy(await open(PAGE))).toEqual(none);
    const all = {
      ...{ user: eve.id, app: randomUUID(), action: 'logout' },
      ...{ from: '2026-03-04', to: '2999-12-31' },
    };
    expect(sentBy(await open(search(all)))).toEqual(all);
    expect(sentBy(await open(search({ ...all, before: '1' })))).toEqual(all);
  });

  // It would put the file in the page.
  it('is not one of htmx', async () => {
    expect(formIn(await open(PAGE))).toContain('hx-boost="false"');
  });

  it('is not there after a search that was refused', async () => {
    const html = await open(`${PAGE}?user=x`, 400);
    expect(formIn(html)).toBeUndefined();
    expect(html).not.toContain('Export CSV');
  });

  it('has an address that leads back to the page', async () => {
    await auditor.get(`${PAGE}/export`).expect(303).expect('location', PAGE);
  });
});
