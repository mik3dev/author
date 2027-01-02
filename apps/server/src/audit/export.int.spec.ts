import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer, type IncomingMessage, request } from 'node:http';
import { type AddressInfo, connect } from 'node:net';
import { text } from 'node:stream/consumers';
import { setTimeout } from 'node:timers/promises';
import { Logger } from '@nestjs/common';
import type { Response } from 'express';
import { afterAll, afterEach, beforeAll, describe, expect, it, onTestFinished, vi } from 'vitest';
import { addEvent, type EventRow, eventsIn, refuseEvents } from '../../test/audit.js';
import { type Account, addAccount, login, openBrowser } from '../../test/browser.js';
import { parseCsv } from '../../test/csv.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureLogs } from '../../test/logs.js';
import { AuditReader } from './audit.reader.js';
import { AuditExport } from './export.js';
import { pruneAudit } from './prune-audit.js';

const PATH = '/console/audit/export';
const FORM = 'application/x-www-form-urlencoded';
const HEADER =
  'id,at,action,outcome,reason,actor_id,actor_name,user_id,user_name,client_id,app_name,sid,ip,details';
const PART = 1000;

let server: TestServer;
let reader: AuditReader;
let eve: Account;
/** The cookie of an auditor. */
let cookie: string;

const cookieOf = async (on: TestServer, account: Account): Promise<string> => {
  const { headers } = await login(openBrowser(on), account).expect(303);
  return (headers['set-cookie'] as unknown as string[])[0]!.split(';')[0]!;
};

beforeAll(async () => {
  server = await startServer();
  reader = server.app.get(AuditReader);
  eve = await addAccount(server, { isAuditor: true, name: 'Eve' });
  cookie = await cookieOf(server, eve);
});
afterEach(() => {
  vi.restoreAllMocks();
});
afterAll(() => server.close());

let addresses = 0;
/** What a browser sends with the form. Each time from another address: the limit is for each one. */
const headersFrom = (on: TestServer, sent: Record<string, string> = {}) => ({
  ...{ accept: 'text/html', origin: on.url, cookie, 'content-type': FORM },
  ...{ 'x-forwarded-for': `10.7.${++addresses >> 8}.${addresses & 255}`, ...sent },
});
const post = (body: string, sent?: Record<string, string>) =>
  fetch(`${server.address}${PATH}`, { method: 'POST', headers: headersFrom(server, sent), body });
const formOf = (filters: Record<string, string>): string =>
  new URLSearchParams({ user: '', app: '', action: '', from: '', to: '', ...filters }).toString();
const exportOf = async (filters: Record<string, string> = {}) => {
  const answer = await post(formOf(filters));
  expect(answer.status).toBe(200);
  return parseCsv(await answer.text());
};
/** An answer that nobody reads until the test does. */
async function unread(on: TestServer, filters: Record<string, string>): Promise<IncomingMessage> {
  const options = { method: 'POST', headers: headersFrom(on), agent: false };
  const sent = request(`${on.address}${PATH}`, options).end(formOf(filters));
  const [answer] = (await once(sent, 'response')) as [IncomingMessage];
  onTestFinished(() => void answer.destroy());
  return answer;
}

/** Events of an app that nobody else has. `size`: about how many characters each one has. */
async function addMany(count: number, { size = 1, on = server } = {}): Promise<string> {
  const app = randomUUID();
  await on.pool.query(
    `INSERT INTO audit_events (action, outcome, client_id, details)
     SELECT 'app.update', 'ok', $1, jsonb_build_object('n', n, 'text', repeat('x', $3))
     FROM generate_series(1, $2) n`,
    [app, count, size],
  );
  return app;
}
const idsOf = async (app: string): Promise<string[]> =>
  (
    await server.pool.query<{ id: string }>(
      'SELECT id FROM audit_events WHERE client_id = $1 ORDER BY id DESC',
      [app],
    )
  ).rows.map(({ id }) => id);

/** Runs `before` ahead of the reading of each part, with its number. */
function onParts(before: (part: number) => unknown = () => {}, of = reader) {
  const page = of.page.bind(of);
  let parts = 0;
  vi.spyOn(of, 'page').mockImplementation(async (search, limit, ...rest) => {
    if (limit === PART) await before(++parts);
    return page(search, limit, ...rest);
  });
  return () => parts;
}
/** The next export, on the side of the server: its response, and when `send` is over. */
function nextExport(on = server): Promise<{ res: Response; done: Promise<void> }> {
  const exports = on.app.get(AuditExport);
  const send = exports.send.bind(exports);
  const next = Promise.withResolvers<{ res: Response; done: Promise<void> }>();
  vi.spyOn(exports, 'send').mockImplementation((res, ...rest) => {
    const done = send(res, ...rest);
    next.resolve({ res, done });
    return done;
  });
  return next.promise;
}
const closed = async (res: Response): Promise<void> => {
  if (!res.closed) await once(res, 'close');
};
/** Until the browser takes no more of what was sent. */
const untilFull = (res: Response) =>
  vi.waitFor(() => expect(res.writableNeedDrain).toBe(true), { timeout: 5000 });
const captureErrors = () => vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
const exportsIn = async (): Promise<EventRow[]> =>
  (
    await server.pool.query<EventRow>(
      `SELECT * FROM audit_events WHERE action = 'audit.exported' ORDER BY id`,
    )
  ).rows;
const countEvents = async (): Promise<number> =>
  (await server.pool.query<{ n: number }>('SELECT count(*)::int AS n FROM audit_events')).rows[0]!
    .n;
const expectIdle = ({ pool }: TestServer) =>
  vi.waitFor(() => expect([pool.idleCount, pool.waitingCount]).toEqual([pool.totalCount, 0]));

describe('the file', () => {
  const nameOf = (day: Date): string =>
    `attachment; filename="author-audit-${day.toISOString().slice(0, 10)}.csv"`;

  it('is a CSV that a browser saves, with the name of the day', async () => {
    const days = [new Date()];
    const answer = await post(formOf({ app: await addMany(1) }));
    days.push(new Date());
    expect(answer.status).toBe(200);
    expect(answer.headers.get('content-type')).toBe('text/csv; charset=utf-8');
    expect(days.map(day => nameOf(day))).toContain(answer.headers.get('content-disposition'));
    expect(answer.headers.get('cache-control')).toBe('no-store');
    const bytes = Buffer.from(await answer.arrayBuffer());
    expect(bytes.subarray(0, 3).toString('hex')).toBe('efbbbf');
    expect(bytes.subarray(3).toString()).toMatch(new RegExp(`^${HEADER}\r\n`));
  });

  it('has every column, and no emails', async () => {
    const ada = await addAccount(server, { name: 'Ada "Countess", Ñ' });
    const grace = await addAccount(server, { name: 'Grace' });
    const app = randomUUID();
    // In the order of `jsonb`.
    const details = { changes: { name: { after: '=1,"2"', before: 'a\r\nb' } } };
    const all = await addEvent(server.pool, {
      ...{ action: 'login.failed', outcome: 'failed', reason: 'busy', ip: '::1', details },
      ...{
        actor_id: ada.id,
        user_id: grace.id,
        client_id: app,
        app_name: 'Año',
        sid: randomUUID(),
      },
    });
    const bare = await addEvent(server.pool, { client_id: app });
    const answer = await (await post(formOf({ app }))).text();
    for (const { email } of [ada, grace]) expect(answer).not.toContain(email);
    const nothing = Object.fromEntries(HEADER.split(',').map(name => [name, '']));
    expect(parseCsv(answer)).toEqual([
      {
        ...nothing,
        ...{ id: bare.id, at: bare.at.toISOString(), action: 'login.succeeded' },
        ...{ outcome: 'ok', client_id: app },
      },
      {
        ...{ id: all.id, at: all.at.toISOString(), action: 'login.failed', outcome: 'failed' },
        ...{ reason: 'busy', actor_id: ada.id, actor_name: ada.name, user_id: grace.id },
        ...{ user_name: 'Grace', client_id: app, app_name: 'Año', sid: all.sid, ip: '::1' },
        details: JSON.stringify(details),
      },
    ]);
  });

  it('has no formula, whoever wrote the text', async () => {
    const user = await addAccount(server, { name: '=HYPERLINK("https://evil.example","a")' });
    const app = randomUUID();
    await addEvent(server.pool, {
      ...{ actor_id: user.id, user_id: user.id, client_id: app, app_name: '@SUM(A1)' },
      ...{ outcome: 'failed', reason: '-1', ip: '+1', details: { uri: '=1' } },
    });
    expect(await exportOf({ app })).toMatchObject([
      {
        ...{ actor_name: `'${user.name}`, user_name: `'${user.name}`, app_name: "'@SUM(A1)" },
        ...{ reason: "'-1", ip: "'+1", details: '{"uri":"=1"}' },
      },
    ]);
  });

  it('has only its first line when nothing matches', async () => {
    const answer = await post(formOf({ app: randomUUID() }));
    expect(await answer.text()).toBe(`${HEADER}\r\n`); // `text()` takes the mark away
    expect((await exportsIn()).at(-1)!.details).toMatchObject({ last: null });
  });
});

describe('the events of an export', () => {
  it('are all of the search, the newest first, read in parts', async () => {
    const app = await addMany(2500);
    const parts = onParts();
    const rows = await exportOf({ app });
    expect(rows.map(({ id }) => id)).toEqual(await idsOf(app));
    expect(rows).toHaveLength(2500);
    expect(parts()).toBe(3);
  });

  it.each([1, 2])('end with a full part: %i of them', async full => {
    const app = await addMany(full * PART);
    const parts = onParts();
    expect((await exportOf({ app })).map(({ id }) => id)).toEqual(await idsOf(app));
    expect(parts()).toBe(full);
  });

  it('match each filter of the form', async () => {
    const app = randomUUID();
    const wanted = {
      ...{ client_id: app, action: 'logout', user_id: eve.id },
      at: new Date('2026-03-04T23:59:59Z'),
    };
    const { id } = await addEvent(server.pool, wanted);
    for (const other of [
      ...[{ client_id: randomUUID() }, { action: 'login.succeeded' }, { user_id: randomUUID() }],
      ...[{ at: new Date('2026-03-03T23:59:59Z') }, { at: new Date('2026-03-05T00:00:00Z') }],
    ]) {
      await addEvent(server.pool, { ...wanted, ...other });
    }
    const filters = { user: eve.id, app, action: 'logout', from: '2026-03-04', to: '2026-03-04' };
    expect((await exportOf(filters)).map(row => row.id)).toEqual([id]);
    expect((await exportsIn()).at(-1)!.details).toEqual({
      filters: {
        ...{ user: eve.id, app, action: 'logout' },
        ...{ from: '2026-03-04T00:00:00.000Z', until: '2026-03-05T00:00:00.000Z' },
      },
      last: id,
    });
  });

  it('are those there were when it began, each once, while others arrive', async () => {
    const app = await addMany(2500);
    const ids = await idsOf(app);
    onParts(() => addEvent(server.pool, { client_id: app }));
    expect((await exportOf({ app })).map(({ id }) => id)).toEqual(ids);
    expect(await idsOf(app)).toHaveLength(2503);
  });

  it('do not have the export itself, which is an event', async () => {
    const earlier = await eventsIn(server.pool);
    const log = captureLogs();
    const rows = await exportOf();
    expect(rows.map(({ id }) => id)).toEqual(earlier.map(({ id }) => id).reverse());
    const [event, ...others] = (await eventsIn(server.pool)).slice(earlier.length);
    expect(others).toEqual([]);
    expect(event).toMatchObject({
      ...{ action: 'audit.exported', outcome: 'ok', actor_id: eve.id, user_id: null },
      ...{ sid: expect.any(String), ip: expect.stringMatching(/^10\.7\./) },
      details: { filters: {}, last: earlier.at(-1)!.id },
    });
    expect(log.raw()).toEqual([
      {
        ...{ event: 'audit.exported', actorId: eve.id, auditId: event!.id },
        ...{ at: event!.at.toISOString(), ip: event!.ip },
      },
    ]);
  });

  it('do not have it either when it is the first that matches', async () => {
    const before = (await exportsIn()).length;
    expect(await exportOf({ action: 'audit.exported' })).toHaveLength(before);
  });
});

describe('an export that fails', () => {
  const remove = async (id: string): Promise<void> => {
    const client = await server.pool.connect();
    await client.query('BEGIN; ALTER TABLE audit_events DISABLE TRIGGER USER');
    await client.query('DELETE FROM audit_events WHERE id = $1', [id]);
    await client.query('ALTER TABLE audit_events ENABLE TRIGGER USER; COMMIT');
    client.release();
  };

  it('sends nothing without its event', async () => {
    const app = await addMany(1);
    const earlier = await exportsIn();
    const error = captureErrors();
    onTestFinished(await refuseEvents(server.pool, 'audit.exported'));
    const answer = await post(formOf({ app }));
    expect(answer.status).toBe(500);
    expect(answer.headers.get('content-disposition')).toBeNull();
    expect(await answer.text()).toContain('Something went wrong');
    expect(await exportsIn()).toEqual(earlier);
    expect(error).toHaveBeenCalledOnce();
  });

  it.each([1, 2, 3])('at part %i is never a short file', async failing => {
    const app = await addMany(2500);
    const error = captureErrors();
    onParts(part => part === failing && server.pool.query('SELECT 1/0'));
    const answer = await post(formOf({ app }));
    expect(answer.status).toBe(failing === 1 ? 500 : 200);
    if (failing === 1) expect(await answer.text()).toContain('Something went wrong');
    else await expect(answer.text()).rejects.toThrow('terminated');
    await expectIdle(server);
    expect(error).toHaveBeenCalledOnce();
    expect(error.mock.calls[0]![0]).toBe('Postgres error 22012');
  });

  // The pruning deletes the oldest ones, also while somebody exports them.
  it('is one whose last events were deleted meanwhile', async () => {
    const app = await addMany(1500);
    const ids = await idsOf(app);
    const error = captureErrors();
    onParts(part => part === 2 && remove(ids.at(-1)!));
    const answer = await post(formOf({ app }));
    await expect(answer.text()).rejects.toThrow('terminated');
    expect(error).toHaveBeenCalledOnce();
    vi.restoreAllMocks();
    expect(await exportOf({ app })).toHaveLength(1499);
  });

  const DAYS = 550;

  // Of 1500 events, the last lines of the file are due: some or all of its second part.
  it.each([1, 400, 500])('is one that the pruning took %i events from', async due => {
    await pruneAudit(server.pool, DAYS); // what other tests left, to count
    const app = randomUUID();
    await server.pool.query(
      `INSERT INTO audit_events (action, outcome, client_id, at)
       SELECT 'app.update', 'ok', $1, now() - make_interval(days => CASE WHEN n <= $2 THEN 600 ELSE 5 END)
       FROM generate_series(1, 1500) n`,
      [app, due],
    );
    const error = captureErrors();
    onParts(async part => {
      if (part === 2) expect(await pruneAudit(server.pool, DAYS)).toBe(due);
    });
    const answer = await post(formOf({ app }));
    await expect(answer.text()).rejects.toThrow('terminated');
    expect(error.mock.calls.map(([message]) => message)).toEqual([
      'Events were deleted during their export',
    ]);
    vi.restoreAllMocks();
    expect(await exportOf({ app })).toHaveLength(1500 - due);
  });

  // The clock of Postgres was set back between the two oldest, and the limit is between them.
  it.each([
    ['user', 'app.enable'],
    ['app', 'app.disable'],
    ['action', 'app.secret'], // of no other test
  ])(
    'is one that the pruning took an event from, but not the one with the lowest id: %s',
    async (filter, action) => {
      await pruneAudit(server.pool, DAYS);
      const [user, app] = [randomUUID(), randomUUID()];
      await server.pool.query(
        `INSERT INTO audit_events (action, outcome, user_id, client_id, at)
         SELECT $3, 'ok', $1, $2, now() - make_interval(days =>
           CASE n WHEN 1 THEN 549 WHEN 2 THEN 551 ELSE 5 END)
         FROM generate_series(1, 1502) n ORDER BY n`,
        [user, app, action],
      );
      captureErrors();
      onParts(async part => {
        if (part === 2) expect(await pruneAudit(server.pool, DAYS)).toBe(1);
      });
      const answer = await post(formOf({ [filter]: { user, app, action }[filter]! }));
      await expect(answer.text()).rejects.toThrow('terminated');
    },
  );

  it('is not one when the pruning took only events of others', async () => {
    await pruneAudit(server.pool, DAYS);
    const app = await addMany(1500);
    await addEvent(server.pool, { at: new Date(Date.now() - 600 * 24 * 3_600_000) });
    onParts(async part => {
      if (part === 2) expect(await pruneAudit(server.pool, DAYS)).toBe(1);
    });
    expect(await exportOf({ app })).toHaveLength(1500);
  });

  // The pruning goes by the time, and the file by the id: the first to go need not be the last line.
  it('is one without its earliest event, wherever that is in the file', async () => {
    const days = { from: '2026-02-03', to: '2026-02-03' };
    const at = (time: string) => addEvent(server.pool, { at: new Date(`2026-02-03T${time}Z`) });
    const all = [await at('10:00:00.002'), await at('10:00:00.001'), await at('10:00:00.003')];
    expect((await exportOf(days)).map(({ id }) => id)).toEqual(all.map(({ id }) => id).reverse());
    const error = captureErrors();
    onParts(() => remove(all[1]!.id));
    expect((await post(formOf(days))).status).toBe(500);
    expect(error).toHaveBeenCalledOnce();
  });

  // There is nothing in an HTTP/1.0 answer that says where it ends.
  it('would look whole with HTTP/1.0, so that gets none', async () => {
    const earlier = await exportsIn();
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => {});
    const body = formOf({});
    const headers = Object.entries({ ...headersFrom(server), 'content-length': body.length });
    const socket = connect(Number(new URL(server.address).port), '127.0.0.1');
    const lines = headers.map(([name, value]) => `${name}: ${value}`);
    socket.write([`POST ${PATH} HTTP/1.0`, ...lines, '', body].join('\r\n'));
    const answer = await text(socket);
    expect(answer).toMatch(/^HTTP\/1\.1 505 /);
    expect(answer).toContain('HTTP/1.1, and try again');
    expect(warn.mock.calls).toEqual([
      [
        'An export was refused: the proxy in front of this server uses HTTP/1.0. ' +
          'Make it use HTTP/1.1, in nginx with "proxy_http_version 1.1"',
      ],
    ]);
    expect(await exportsIn()).toEqual(earlier);
  });
});

describe('a browser', () => {
  const BIG = { size: 20_000 }; // 20 MB a part, which no buffers of a connection hold

  it('that is slow keeps no connection, and only the part that it is taking', async () => {
    const app = await addMany(2500, BIG);
    const parts = onParts();
    const sending = nextExport();
    const answer = await unread(server, { app });
    await untilFull((await sending).res);
    expect(parts()).toBe(1);
    await expectIdle(server);
    expect(parseCsv(await text(answer)).map(({ id }) => id)).toEqual(await idsOf(app));
    expect(parts()).toBe(3);
  });

  it('that leaves is no error, and nothing more is read', async () => {
    const app = await addMany(2500, BIG);
    const error = captureErrors();
    const parts = onParts();
    const sending = nextExport();
    const answer = await unread(server, { app });
    const { res, done } = await sending;
    await untilFull(res);
    answer.destroy();
    await closed(res);
    await done;
    await expectIdle(server);
    expect(parts()).toBe(1);
    expect(error).not.toHaveBeenCalled();
  });

  it.each([1, 2])('that leaves while part %i is read is no error either', async leaving => {
    const app = await addMany(2500);
    const error = captureErrors();
    const controller = new AbortController();
    const sending = nextExport();
    const parts = onParts(async part => {
      if (part !== leaving) return;
      controller.abort();
      await closed((await sending).res);
    });
    const sent = fetch(`${server.address}${PATH}`, {
      ...{ method: 'POST', headers: headersFrom(server), body: formOf({ app }) },
      signal: controller.signal,
    });
    await expect(sent.then(answer => answer.text())).rejects.toThrow('aborted');
    await (
      await sending
    ).done;
    await expectIdle(server);
    expect(parts()).toBe(leaving);
    expect(error).not.toHaveBeenCalled();
  });

  /** The five minutes of a browser that takes nothing, in less. */
  const shortenWait = (toMs: number): void => {
    const original = globalThis.setTimeout;
    vi.spyOn(globalThis, 'setTimeout').mockImplementation(((run: () => void, ms?: number) =>
      original(run, ms === 5 * 60_000 ? toMs : ms)) as typeof original);
  };

  it('that stops reading is cut after five minutes', async () => {
    shortenWait(300);
    const app = await addMany(2500, BIG);
    const error = captureErrors();
    const parts = onParts();
    const sending = nextExport();
    const answer = await unread(server, { app });
    const { res, done } = await sending;
    await closed(res);
    await done;
    await expect(text(answer)).rejects.toThrow('aborted');
    expect(parts()).toBe(1);
    expect(error).not.toHaveBeenCalled();
  });

  // Each part takes longer than that, and so does the whole.
  it('that is slow but goes on reading is not cut', async () => {
    shortenWait(1000); // a busy machine may stop for a while too
    const app = await addMany(2500, BIG);
    const answer = await unread(server, { app });
    const start = Date.now();
    let size = 0;
    let pauseAt = 0;
    for await (const chunk of answer as AsyncIterable<Buffer>) {
      size += chunk.length;
      if (size < pauseAt) continue;
      pauseAt = size + 1_000_000;
      await setTimeout(100);
    }
    expect(Date.now() - start).toBeGreaterThan(4000);
    expect(size).toBeGreaterThan(2500 * BIG.size);
    expect(answer.complete).toBe(true);
  });

  it('is cut when the server closes, and it does not look like the end', async () => {
    const other = await startServer();
    onTestFinished(() => other.close().catch(() => {}));
    const auditor = await addAccount(other, { isAuditor: true });
    const own = await cookieOf(other, auditor);
    const app = await addMany(2500, { ...BIG, on: other });
    const error = captureErrors();
    const headers = { ...headersFrom(other), cookie: own };
    const sent = request(`${other.address}${PATH}`, { method: 'POST', headers, agent: false });
    const [answer] = (await once(sent.end(formOf({ app })), 'response')) as [IncomingMessage];
    const start = Date.now();
    await other.close();
    expect(Date.now() - start).toBeLessThan(9000);
    await expect(text(answer)).rejects.toThrow('aborted');
    expect(error).not.toHaveBeenCalled();
  });
});

describe('a form', () => {
  const some = randomUUID();

  it.each([
    ['a user', 'user=x', 'user'],
    ['a user twice', `user=${some}&user=${some}`, 'user'],
    ['a list of apps', `app[]=${some}`, 'app'],
    ['an app', 'app=x', 'app'],
    ['an action', 'action=x', 'action'],
    ['a day', 'from=2027-02-30', 'from'],
    ['days in the wrong order', 'from=2027-01-02&to=2027-01-01', 'to'],
    ['a user after 999 fields', `${'a&'.repeat(999)}user=x`, 'user'],
  ])('with a wrong filter gets the page, and no file: %s', async (_, body, field) => {
    const earlier = await countEvents();
    const answer = await post(body);
    expect(answer.status).toBe(400);
    const html = await answer.text();
    expect(html).toContain('Nothing was searched.');
    expect(html).toMatch(new RegExp(`id="${field}"[^>]*aria-invalid="true"`));
    expect(html).not.toContain('Export CSV');
    expect(await countEvents()).toBe(earlier);
  });

  it.each([
    ['too many parameters', `${'a&'.repeat(1000)}app=${some}`, FORM, 413],
    ['too long', `a=${'x'.repeat(11_000)}&app=${some}`, FORM, 413],
    ['another format', JSON.stringify({ app: some }), 'application/json', 415],
    ['no format', `app=${some}`, 'text/plain', 415],
  ])('that is not read whole gets no file: %s', async (_, body, type, status) => {
    const earlier = await countEvents();
    const answer = await post(body, { 'content-type': type });
    expect(answer.status).toBe(status);
    expect(answer.headers.get('content-disposition')).toBeNull();
    expect(await countEvents()).toBe(earlier);
  });

  it('of somebody else, or of another site, gets no file', async () => {
    const earlier = await exportsIn();
    const user = await cookieOf(server, await addAccount(server));
    expect((await post(formOf({}), { cookie: user })).status).toBe(403);
    expect((await post(formOf({}), { origin: 'https://evil.example' })).status).toBe(403);
    expect((await post(formOf({}), { cookie: '' })).status).toBe(401);
    expect(await exportsIn()).toEqual(earlier);
  });

  // Whatever they say about who asks: that is for the pages that other sites lead to.
  it('is taken ten times a minute from one address, also with other headers', async () => {
    const body = formOf({ app: randomUUID() });
    const SENT = [
      ...[{}, { 'sec-fetch-dest': 'empty' }, { 'sec-fetch-dest': 'document' }],
      ...[{ 'sec-purpose': 'prefetch' }, { 'sec-fetch-site': 'same-origin' }],
      ...[{ 'sec-fetch-site': 'same-site' }, { 'sec-fetch-site': 'cross-site' }],
    ] as Record<string, string>[];
    const ask = async (i: number): Promise<number> =>
      (await post(body, { 'x-forwarded-for': '10.8.0.2', ...SENT[i % SENT.length] })).status;
    for (let i = 0; i < 10; i++) expect(await ask(i), String(i)).toBe(200);
    const earlier = await exportsIn();
    for (let i = 10; i < 20; i++) expect(await ask(i), String(i)).toBe(429);
    expect(await exportsIn()).toEqual(earlier);
    expect((await post(body)).status).toBe(200); // from another one
  });
});

describe('an export of one’s own events', () => {
  it('has them as `view` shows them, and its event says whose they are', async () => {
    const grace = await addAccount(server, { name: 'Grace' });
    const own = await addEvent(server.pool, { actor_id: eve.id, user_id: grace.id });
    await addEvent(server.pool, { actor_id: grace.id, user_id: eve.id });
    const viewer = { user: grace, sid: randomUUID(), cookie: '' };
    const log = captureLogs();
    const small = createServer((_, res) => {
      void server.app
        .get(AuditExport)
        .send(res as Response, { ownOf: grace.id }, viewer, ({ id, at, action, outcome }) => ({
          ...{ id, at, action, outcome, ip: 'hidden' },
        }));
    }).listen(0, '127.0.0.1');
    onTestFinished(() => void small.close());
    await once(small, 'listening');
    const answer = await fetch(`http://127.0.0.1:${(small.address() as AddressInfo).port}`);
    expect(parseCsv(await answer.text())).toMatchObject([
      { id: own.id, ip: 'hidden', actor_id: '', actor_name: '', user_id: '' },
    ]);
    expect((await exportsIn()).at(-1)).toMatchObject({
      ...{ actor_id: grace.id, user_id: grace.id, sid: viewer.sid },
      details: { filters: { own: true }, last: own.id },
    });
    expect(log.raw()).toMatchObject([{ actorId: grace.id, userId: grace.id }]);
  });
});
