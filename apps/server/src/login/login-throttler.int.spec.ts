import { Logger } from '@nestjs/common';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { addAccount, changePassword, login, openBrowser } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';

const MINUTE = 60_000;

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
  // Without one, /login sends a new visitor to /setup.
  await addAccount(server, { isAdmin: true });
});
afterAll(() => server.close());

const open = () => openBrowser(server);
const wrong = (email: string) => ({ email, password: 'wrong password' });

/** Moves the clock that the limits read; everything else keeps the real one. */
async function later<T>(ms: number, run: () => PromiseLike<T>): Promise<T> {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + ms });
  try {
    return await run();
  } finally {
    vi.useRealTimers();
  }
}

describe('login limits', () => {
  it('limits one account to 10 attempts in 15 minutes, across different IPs', async () => {
    const account = await addAccount(server);
    for (let i = 0; i < 10; i++) {
      const email = i % 2 ? account.email : ` ${account.email.toUpperCase()}`;
      await login(open(), wrong(email)).expect(401);
    }
    const res = await login(open(), account).expect(429);
    expect(res.text).toContain('Too many requests');
    expect(res.text).toContain('Try again later');
    expect(res.text).toContain('href="/assets/app.css"');
    await login(open(), await addAccount(server)).expect(303); // another account
    await later(14 * MINUTE, () => login(open(), account).expect(429));
    await later(15 * MINUTE + 1000, () => login(open(), account).expect(303));
  });

  it('limits one IP to 10 attempts per minute, with the same answer', async () => {
    const browser = open();
    for (let i = 0; i < 10; i++) {
      await login(browser, wrong(`nobody-${i}@example.com`)).expect(401);
    }
    const byIp = await login(browser, wrong('nobody@example.com')).expect(429);
    await browser.get('/login').expect(200); // only posts count
    await later(MINUTE + 1000, () => login(browser, wrong('nobody@example.com')).expect(401));

    const email = 'victim@example.com';
    for (let i = 0; i < 10; i++) await login(open(), wrong(email)).expect(401);
    const byAccount = await login(open(), wrong(email)).expect(429);
    expect(byAccount.text).toBe(byIp.text);
    const names = (res: typeof byIp) => Object.keys(res.headers).sort();
    expect(names(byAccount)).toEqual(names(byIp));
    expect(names(byIp).join()).not.toMatch(/retry-after|ratelimit/);
  });

  it('limits the password changes of one account, whatever the form says', async () => {
    const account = await addAccount(server, { mustChangePassword: true });
    const [one, two] = [open(), open()];
    await login(one, account).expect(303);
    await login(two, account).expect(303);
    const attempt = (n: number) =>
      (n % 2 ? one : two)
        .post('/login/password')
        .type('form')
        .send({ password: 'short', email: `other-${n}@example.com` });
    for (let i = 0; i < 10; i++) await attempt(i).expect(400);
    await attempt(10).expect(429);
    await attempt(11).expect(429);
  });

  it('limits password changes per IP, also without a session', async () => {
    const browser = open();
    for (let i = 0; i < 10; i++) await changePassword(browser, 'x').expect(303);
    await changePassword(browser, 'x').expect(429);
  });

  it('logs one event when a block starts, not one per refused request', async () => {
    const log = vi.spyOn(Logger.prototype, 'log').mockImplementation(() => {});
    const throttled = () =>
      log.mock.calls
        .map(([line]) => String(line))
        .filter(line => line.includes('throttled'))
        .map(line => JSON.parse(line));
    const event = { event: 'login.failed', reason: 'throttled' };
    try {
      const { email } = await addAccount(server);
      for (let i = 0; i < 10; i++) await login(open(), wrong(email)).expect(401);
      expect(throttled()).toEqual([]);
      for (let i = 0; i < 3; i++) await login(open(), wrong(email)).expect(429);
      expect(throttled()).toEqual([event]); // the account's
      await later(14 * MINUTE, () => login(open(), wrong(email)).expect(429));
      expect(throttled()).toHaveLength(1);

      const browser = open();
      const spend = async () => {
        for (let i = 0; i < 10; i++) await changePassword(browser, 'x').expect(303);
        for (let i = 0; i < 3; i++) await changePassword(browser, 'x').expect(429);
      };
      await spend();
      expect(throttled()).toEqual([event, event]); // the address's
      await later(MINUTE + 1, spend); // a new block, as soon as the first one ends
      expect(throttled()).toEqual([event, event, event]);
    } finally {
      log.mockRestore();
    }
  });
});
