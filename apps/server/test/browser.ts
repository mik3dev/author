import { randomUUID } from 'node:crypto';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import request from 'supertest';
import { type User, UsersRepository } from '../src/users/users.repository.js';
import type { TestServer } from './harness.js';

export type Browser = ReturnType<typeof request.agent>;
export type Account = User & { password: string };

/** What the forms of the login carry along. */
type Hidden = { request?: string; to?: string | string[] };

let addresses = 0;

/** Keeps cookies and sends what a browser sends. Each one has its own IP: the limits are per IP. */
export function openBrowser({ url, address }: Pick<TestServer, 'url' | 'address'>): Browser {
  const n = ++addresses;
  return request
    .agent(address)
    .set('accept', 'text/html')
    .set('origin', url)
    .set('x-forwarded-for', `10.1.${n >> 8}.${n & 255}`);
}

export async function addAccount(
  { app }: Pick<TestServer, 'app'>,
  {
    isAuditor = false,
    ...options
  }: Partial<Pick<User, 'name' | 'isAdmin' | 'isAuditor' | 'mustChangePassword'>> = {},
): Promise<Account> {
  const password = `pass ${randomUUID()}`;
  const users = app.get(UsersRepository);
  const user = await users.create({
    email: `${randomUUID()}@example.com`,
    name: 'Ada',
    passwordHash: await app.get(PasswordService).hash(password),
    isAdmin: false,
    mustChangePassword: false,
    ...options,
  });
  if (user === 'duplicate') throw new Error('duplicate');
  if (isAuditor) await users.setAuditor(user.id, true);
  return { ...user, isAuditor, password };
}

export const login = (
  browser: Browser,
  { email, password }: { email: string; password: string },
  hidden: Hidden = {},
) =>
  browser
    .post('/login')
    .type('form')
    .send({ email, password, ...hidden });

export const changePassword = (browser: Browser, password: string, hidden: Hidden = {}) =>
  browser
    .post('/login/password')
    .type('form')
    .send({ password, ...hidden });

/** Where a page that goes on by itself leads: its refresh and its link say the same. */
export function continuation({ text }: { text: string }): string {
  const refresh = /<meta http-equiv="refresh" content="0;url=([^"]*)">/.exec(text)?.[1];
  const link = /<a href="([^"]*)">Continue<\/a>/.exec(text)?.[1];
  if (refresh === undefined || refresh !== link) throw new Error('not a page that continues');
  return unescapeHtml(refresh);
}

const ENTITIES = new Map([
  ['&#x3D;', '='],
  ['&#x27;', "'"],
  ['&#x60;', '`'],
  ['&quot;', '"'],
  ['&lt;', '<'],
  ['&gt;', '>'],
  ['&amp;', '&'],
]);

/** What the templates escape, as the browser reads it. */
export const unescapeHtml = (text: string): string =>
  text.replace(/&(?:#x(?:3D|27|60)|quot|lt|gt|amp);/g, entity => ENTITIES.get(entity)!);

/** What the form of a page sends without anybody typing. */
export const hiddenFields = ({ text }: { text: string }): Record<string, string> =>
  Object.fromEntries(
    [...text.matchAll(/<input type="hidden" name="([^"]*)" value="([^"]*)">/g)].map(
      ([, name, value]) => [name!, unescapeHtml(value!)],
    ),
  );
