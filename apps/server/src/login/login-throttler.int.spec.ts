import { Logger } from '@nestjs/common';
import type { Test } from 'supertest';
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

/** `times` attempts, one after the other. All of them have to get the same status. */
async function attempts(times: number, status: number, attempt: (n: number) => Test) {
  for (let i = 0; i < times; i++) await attempt(i).expect(status);
}

let networks = 0;

/** Somebody with a temporary password. `change` tries one too short, 10 times from each address. */
async function restricted() {
  const network = `10.9.${++networks}`;
  const account = await addAccount(server, { mustChangePassword: true });
  const browser = open();
  await login(browser, account).expect(303);
  const change = (n: number) =>
    browser
      .post('/login/password')
      .set('x-forwarded-for', `${network}.${Math.floor(n / 10)}`)
      .type('form')
      .send({ password: 'short', email: `other-${n}@example.com` });
  return { change };
}

describe('login limits', () => {
  it('blocks who guesses, and lets the owner in from another address', async () => {
    const account = await addAccount(server);
    const attacker = open();
    await attempts(10, 401, i =>
      login(attacker, wrong(i % 2 ? account.email : ` ${account.email.toUpperCase()}`)),
    );
    const res = await login(attacker, account).expect(429);
    expect(res.text).toContain('Too many requests');
    expect(res.text).toContain('Try again later');
    expect(res.text).toContain('href="/assets/app.css"');
    await login(open(), account).expect(303);
    await login(attacker, await addAccount(server)).expect(303); // another account
    await later(14 * MINUTE, () => login(attacker, account).expect(429));
    await later(15 * MINUTE + 1000, () => login(attacker, account).expect(303));
  });

  it('counts the addresses of one IPv6 /56 as one, also for an account', async () => {
    const { email } = await addAccount(server);
    const from = (address: string) =>
      login(open(), wrong(email)).set('x-forwarded-for', address).redirects(0);
    await attempts(10, 401, i => from(`2001:db8:5:1${i}::1`));
    await from('2001:db8:5:1a::1').expect(429);
    await from('2001:db8:5:100::1').expect(401);
  });

  it('limits one account to 200 attempts in 15 minutes from all addresses, and counts no refused one', async () => {
    const account = await addAccount(server);
    const attacker = open();
    await attempts(10, 401, () => login(attacker, wrong(account.email)));
    await attempts(20, 429, () => login(attacker, wrong(account.email)));
    const others = Array.from({ length: 19 }, open);
    for (let i = 0; i < 10; i++) {
      const answers = await Promise.all(others.map(other => login(other, wrong(account.email))));
      expect(answers.map(({ status }) => status)).toEqual(others.map(() => 401));
    }
    await login(open(), account).expect(429);
    await later(15 * MINUTE + 1000, () => login(open(), account).expect(303));
  }, 120_000);

  it('limits one address to 30 attempts per minute, and counts no refused one for an account', async () => {
    const browser = open();
    const { email } = await addAccount(server);
    await attempts(30, 401, i => login(browser, wrong(`nobody-${i}@example.com`)));
    await attempts(10, 429, () => login(browser, wrong(email)));
    await browser.get('/login').expect(200); // only posts count
    await later(MINUTE + 1000, () => attempts(10, 401, () => login(browser, wrong(email))));
  });

  it('takes the limit of an address from LOGIN_LIMIT_PER_MINUTE', async () => {
    const other = await startServer({}, {}, { LOGIN_LIMIT_PER_MINUTE: '2' });
    try {
      const browser = openBrowser(other);
      await attempts(2, 401, i => login(browser, wrong(`nobody-${i}@example.com`)));
      await login(browser, wrong('nobody@example.com')).expect(429);
      await attempts(2, 303, () => changePassword(browser, 'x'));
      await changePassword(browser, 'x').expect(429);
    } finally {
      await other.close();
    }
  });

  it('gives the same answer for every limit', async () => {
    const browser = open();
    const { email } = await addAccount(server);
    await attempts(10, 401, () => login(browser, wrong(email)));
    const byAccountAndAddress = await login(browser, wrong(email)).expect(429);
    await attempts(19, 401, i => login(browser, wrong(`nobody-${i}@example.com`)));
    const byAddress = await login(browser, wrong(email)).expect(429);
    const session = await restricted();
    await attempts(200, 400, i => session.change(i));
    const byAccount = await session.change(200).expect(429);
    const names = (res: typeof byAddress) => Object.keys(res.headers).sort();
    for (const res of [byAccountAndAddress, byAccount]) {
      expect(res.text).toBe(byAddress.text);
      expect(names(res)).toEqual(names(byAddress));
    }
    expect(names(byAddress).join()).not.toMatch(/retry-after|ratelimit/);
  });

  it('limits the password changes of one account, whatever the form says', async () => {
    const session = await restricted();
    const from = (address: string) => (i: number) =>
      session.change(i).set('x-forwarded-for', address);
    await attempts(10, 400, from('10.8.0.1'));
    await attempts(20, 429, from('10.8.0.1'));
    await attempts(190, 400, i => session.change(i)); // from 19 others
    await session.change(190).expect(429);
    await attempts(10, 400, (await restricted()).change); // another account
  });

  it('limits password changes per address, also without a session', async () => {
    const browser = open();
    await attempts(30, 303, () => changePassword(browser, 'x'));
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
      const guess = () => login(attacker, wrong(email));
      const attacker = open();
      await attempts(10, 401, guess);
      expect(throttled()).toEqual([]);
      await attempts(3, 429, guess);
      expect(throttled()).toEqual([event]); // the account's
      await later(14 * MINUTE, () => guess().expect(429));
      expect(throttled()).toHaveLength(1);

      const browser = open();
      const spend = async () => {
        await attempts(30, 303, () => changePassword(browser, 'x'));
        await attempts(3, 429, () => changePassword(browser, 'x'));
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
