import { randomUUID } from 'node:crypto';
import type { Server } from 'node:http';
import { connect, type Socket } from 'node:net';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { Logger } from '@nestjs/common';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  onTestFinished,
  vi,
} from 'vitest';
import { addAccount, changePassword, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import { captureWarnings } from '../../test/logs.js';
import { AuditLog } from '../audit/audit-log.js';
import { UsersRepository } from '../users/users.repository.js';

let server: TestServer;
let passwords: PasswordService;
beforeAll(async () => {
  server = await startServer();
  passwords = server.app.get(PasswordService);
  await addAccount(server, { isAdmin: true }); // without one, /login leads to /setup
});
afterAll(() => server.close());
beforeEach(async () => {
  await server.app.get(AuditLog).settled(); // the warnings of the test before
  vi.spyOn(Logger.prototype, 'log').mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

const open = () => openBrowser(server);
/** Another one each time: 200 attempts would block the account. */
const nobody = () => ({ email: `${randomUUID()}@example.com`, password: 'wrong password' });

/** Makes every hash for an unknown user wait until `release`. */
function holdHashes() {
  const gate = Promise.withResolvers<false>();
  onTestFinished(() => gate.resolve(false)); // a test that fails must not hold up the next ones
  const state = { waiting: 0 };
  const hash = vi.spyOn(passwords, 'verifyDummy').mockImplementation(() => {
    state.waiting += 1;
    return gate.promise;
  });
  const release = () => {
    gate.resolve(false);
    hash.mockRestore();
  };
  return { state, release };
}

/** Logins for unknown users that wait for their hash until `release`. */
async function hold(count: number) {
  const { state, release } = holdHashes();
  const statuses: number[] = [];
  const answers = Promise.all(
    Array.from({ length: count }, async () => {
      statuses.push((await login(open(), nobody())).status);
    }),
  );
  // An answer before the release is one that found no place.
  await vi.waitFor(() => expect({ ...state, statuses }).toEqual({ waiting: count, statuses: [] }), {
    timeout: 10_000,
  });
  return {
    release: async () => {
      release();
      await answers;
      return statuses;
    },
  };
}

/** Logins whose clients close the connection while the server hashes, until `release`. */
async function holdWithoutClients(count: number) {
  const { state, release } = holdHashes();
  const { hostname, port } = new URL(server.address);
  const http: Server = server.app.getHttpServer();
  const closed: Promise<void>[] = [];
  const watch = (socket: Socket) =>
    void closed.push(new Promise(resolve => socket.once('close', () => resolve())));
  http.on('connection', watch);
  const sockets = Array.from({ length: count }, (_, i) => {
    const body = new URLSearchParams(nobody()).toString();
    const head = [
      'POST /login HTTP/1.1',
      `Host: ${hostname}`,
      `Origin: ${server.url}`,
      `X-Forwarded-For: 10.5.0.${i}`,
      'Content-Type: application/x-www-form-urlencoded',
      `Content-Length: ${body.length}`,
    ];
    const socket = connect(Number(port), hostname);
    socket.write(`${head.join('\r\n')}\r\n\r\n${body}`);
    return socket;
  });
  await vi.waitFor(() => expect(state.waiting).toBe(count), { timeout: 10_000 });
  http.off('connection', watch);
  for (const socket of sockets) socket.destroy();
  await Promise.all(closed); // the server's side: it knows
  return { release };
}

/** Somebody who signed in with a temporary password. */
async function withTemporaryPassword() {
  const browser = open();
  await login(browser, await addAccount(server, { mustChangePassword: true })).expect(303);
  return browser;
}

describe('logins that wait for a password hash', () => {
  it('are 50 at most: one more is told at once to come back', async () => {
    const [account, browser] = [await addAccount(server), await withTemporaryPassword()];
    const { release } = await hold(50);
    const find = vi.spyOn(server.app.get(UsersRepository), 'findByEmail');
    const error = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
    const events = captureWarnings(server, 'login.failed');
    const ip = '10.6.0.1';
    const known = await login(open(), account).set('x-forwarded-for', ip).expect(503);
    expect(known.headers['retry-after']).toBe('5');
    expect(known.text).toContain('The server is busy');
    expect(known.text).toContain('Try again in a moment.');
    expect((await login(open(), nobody()).expect(503)).text).toBe(known.text);
    await changePassword(browser, 'a new password of mine').expect(503);
    expect(find).not.toHaveBeenCalled();
    expect(error).not.toHaveBeenCalled(); // no stack for each of them
    expect((await events())[0]).toEqual({ event: 'login.failed', reason: 'busy', ip });
    await open().get('/login').expect(200);
    expect(await release()).toEqual(Array.from({ length: 50 }, () => 401));
    await login(open(), account).expect(303);
    await changePassword(browser, 'a new password of mine').expect(303);
  });

  it('are 50 at most also when more come at once, while the limits are still being checked', async () => {
    const browser = await withTemporaryPassword();
    const gate = Promise.withResolvers<boolean>();
    onTestFinished(() => gate.resolve(true));
    const hash = vi.spyOn(passwords, 'verify').mockReturnValue(gate.promise);
    const statuses: number[] = [];
    const answers = Array.from({ length: 60 }, async (_, i) => {
      const change = changePassword(browser, 'a new password of mine');
      statuses.push((await change.set('x-forwarded-for', `10.4.0.${i}`)).status);
    });
    await vi.waitFor(() => expect(hash.mock.calls.length + statuses.length).toBe(60), 10_000);
    expect(statuses).toEqual(Array.from({ length: 10 }, () => 503));
    gate.resolve(true); // the same as the temporary one
    await Promise.all(answers);
    expect(statuses.slice(10)).toEqual(Array.from({ length: 50 }, () => 400));
  });

  it('cost whoever is turned away nothing of the budget of the account', async () => {
    const [account, owner] = [await addAccount(server), open()];
    const browser = await withTemporaryPassword();
    const events = captureWarnings(server, 'login.failed');
    const { release } = await hold(50);
    for (let i = 0; i < 12; i++) {
      await login(owner, account).expect(503);
      await changePassword(browser, 'a new password of mine').expect(503);
    }
    expect((await events()).map(({ reason }) => reason)).toEqual(
      Array.from({ length: 24 }, () => 'busy'),
    );
    await release();
    await login(owner, account).expect(303);
    await changePassword(browser, 'a new password of mine').expect(303);
  });

  it('cost whoever is turned away the budget of the address', async () => {
    const attacker = open();
    const { release } = await hold(50);
    for (let i = 0; i < 30; i++) await login(attacker, nobody()).expect(503);
    await login(attacker, nobody()).expect(429);
    await release();
    await login(attacker, nobody()).expect(429);
  });

  it('keep their place when their clients have gone: the hash still runs', async () => {
    const { release } = await holdWithoutClients(50);
    await login(open(), nobody()).expect(503);
    release();
    await login(open(), nobody()).expect(401);
  });

  it.each<[string, () => Promise<unknown>]>([
    ['the right password', async () => login(open(), await addAccount(server)).expect(303)],
    ['a request that is over', () => login(open(), nobody(), { request: 'x' }).expect(400).then()],
    [
      'an error',
      async () => {
        vi.spyOn(Logger.prototype, 'error').mockImplementation(() => {});
        vi.spyOn(passwords, 'verifyDummy').mockRejectedValueOnce(new Error('no memory'));
        await login(open(), nobody()).expect(500);
      },
    ],
    ['a client that has gone', async () => (await holdWithoutClients(1)).release()],
    ['a new password', async () => changePassword(await withTemporaryPassword(), 'a'.repeat(15))],
    ['a password too short', async () => changePassword(await withTemporaryPassword(), 'short')],
  ])('leave their place after %s', async (_, wayOut) => {
    await wayOut();
    const { release } = await hold(50); // one place taken for good, and one of them gets a 503
    await login(open(), nobody()).expect(503);
    await release();
  });
});
