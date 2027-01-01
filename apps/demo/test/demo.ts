import type { NestExpressApplication } from '@nestjs/platform-express';
import { expect, vi } from 'vitest';
// The real server, with its own test harness and helpers: the demo is a client of what we ship.
import type { AppInput } from '../../server/src/apps/app-input.js';
import { AppsService } from '../../server/src/apps/apps.service.js';
import { ACTOR, appInput } from '../../server/test/apps.js';
import {
  type Account,
  addAccount,
  type Browser,
  continuation,
  login,
  openBrowser,
} from '../../server/test/browser.js';
import { holdPort, type TestServer } from '../../server/test/harness.js';
import { refreshFamiliesOf, type Scene } from '../../server/test/token-client.js';
import type { DemoConfig } from '../src/config.js';
import { createApp } from '../src/create-app.js';
import type { LoginResult } from '../src/oidc.js';
import { Sessions } from '../src/sessions.js';

export interface Demo {
  url: string;
  address: string;
  app: NestExpressApplication;
}

export async function startDemo(
  server: TestServer,
  changes: Partial<DemoConfig> = {},
): Promise<Demo> {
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

export interface Registered {
  clientId: string;
  secret: string;
}

/** An app in author with the three values of the demo's start page. */
export async function registerDemo(
  server: TestServer,
  { url }: Pick<Demo, 'url'>,
  changes: Partial<AppInput> = {},
): Promise<Registered> {
  const { app, secret } = await server.app.get(AppsService).create(
    appInput({
      redirectUris: [`${url}/callback`],
      postLogoutRedirectUris: [`${url}/`],
      audience: `${url}/api`,
      ...changes,
    }),
    ACTOR,
  );
  return { clientId: app.clientId, secret: secret ?? '' };
}

/** What a browser asks its host for. */
export const pathOf = (url: string): string => {
  const { pathname, search } = new URL(url, 'http://localhost');
  return pathname + search;
};

/** `POST /login` of the demo: where it sends the browser. */
export async function start(browser: Browser, fields: Record<string, string>): Promise<string> {
  const res = await browser.post('/login').type('form').send(fields).expect(303);
  return res.headers.location as string;
}

/** At author, from the authorization request to the address of the demo's callback. */
export async function signInAt(
  author: Browser,
  account: Account,
  authorizationUrl: string,
): Promise<string> {
  const authorize = await author.get(pathOf(authorizationUrl)).expect(303);
  const loginPath = authorize.headers.location as string;
  let res = await author.get(loginPath);
  if (res.status === 200) {
    const request = new URL(loginPath, 'http://localhost').searchParams.get('request') as string;
    res = await author.get(continuation(await login(author, account, { request })));
  }
  expect(res.status).toBe(303);
  return res.headers.location as string;
}

/** From the demo's form to the answer of its callback. */
export async function logIn(
  browser: Browser,
  author: Browser,
  account: Account,
  { clientId, secret }: Registered,
) {
  const authorizationUrl = await start(browser, { client_id: clientId, client_secret: secret });
  const callback = await signInAt(author, account, authorizationUrl);
  return { authorizationUrl, callback, res: await browser.get(pathOf(callback)) };
}

interface Answer {
  headers: Record<string, unknown>;
}

export const cookieOf = (res: Answer): string => [res.headers['set-cookie']].flat().join('\n');

/** The `name=value` that a response sets, to send back by hand. */
export const pairOf = (res: Answer): string => cookieOf(res).split(';')[0] as string;

/** What the demo holds for the session of a `name=value`. */
export const loginOf = ({ app }: Pick<Demo, 'app'>, pair: string): LoginResult | undefined =>
  app.get(Sessions).get(pair.split('=')[1])?.result;

/** Somebody who is signed in to the demo: their two sides, and what the demo holds for them. */
export async function signedIn(server: TestServer, demo: Demo, changes: Partial<AppInput> = {}) {
  const account = await addAccount(server);
  const [browser, author] = [openBrowser(demo), openBrowser(server)];
  const app = await registerDemo(server, demo, changes);
  const cookie = pairOf((await logIn(browser, author, account, app)).res);
  const held = (): LoginResult => {
    const login = loginOf(demo, cookie);
    if (login === undefined) throw new Error('not signed in');
    return login;
  };
  return { account, app, browser, author, cookie, held };
}

/** How many families of refresh tokens the user has in author, and how many of them are revoked. */
export const familiesOf = (server: TestServer, { id: userId }: Account) =>
  refreshFamiliesOf(server, { grant: { userId } } as Scene);

/**
 * Holds back the first answer of author to `path`: `served` settles once author has done its part,
 * and the demo waits until `release`. `calls` counts the requests to `path`.
 */
export function holdAnswer(path: string) {
  const [served, held] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()];
  const send = globalThis.fetch;
  let calls = 0;
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const res = await send(input, init);
    if (String(input).endsWith(path) && ++calls === 1) {
      served.resolve();
      await held.promise;
    }
    return res;
  });
  return { served: served.promise, release: held.resolve, calls: () => calls };
}
