import { createEnvelope, generateKek } from '@mik3dev/auth-envelope';
import { ENVELOPE, type Envelope } from '@mik3dev/nestjs-auth/envelope';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { type ParamChanges, toParams } from '../../test/apps.js';
import { hiddenFields } from '../../test/browser.js';
import { startServer, type TestServer } from '../../test/harness.js';
import {
  browserWith,
  emailOfUser,
  expectSessionEnded,
  expectSessionOpen,
  OUT,
  type SignedIn,
  signInToNotes,
} from '../../test/logout.js';

let server: TestServer;
beforeAll(async () => {
  server = await startServer();
});
afterAll(() => server.close());
afterEach(() => {
  vi.useRealTimers();
});

describe('POST /end-session', () => {
  /** A form post from the page of an app: another site, and no cookie. */
  const post = (params: ParamChanges) =>
    browserWith(server)
      .post('/end-session')
      .set({ origin: 'https://app.example', 'sec-fetch-site': 'cross-site' })
      .type('form')
      .send(toParams(params).toString());

  const addressOf = async (params: ParamChanges): Promise<string> =>
    String((await post(params).expect(303)).headers.location);
  /** What a request is sealed with, and for, by an envelope of this server. */
  const SEALED = /^\/end-session\?sealed=[A-Za-z0-9._-]+$/;
  const MINUTE = 60_000;

  it('answers 303 to the same request as GET, with nothing of it to read', async () => {
    const scene = await signInToNotes(server);
    const params = {
      id_token_hint: scene.hint,
      client_id: scene.app.clientId,
      post_logout_redirect_uri: OUT,
      state: 'a b&c=é',
    };
    const extra = { logout_hint: 'ada', ui_locales: 'es', other: 'x', client_secret: '' };
    const res = await post({ ...params, ...extra }).expect(303);
    expect(res.headers).not.toHaveProperty('set-cookie');
    const address = String(res.headers.location);
    expect(address).toMatch(SEALED);
    for (const part of scene.hint.split('.')) expect(address).not.toContain(part);
    await expectSessionOpen(server, scene);
    const { headers } = await browserWith(server, scene.cookieValue).get(address).expect(303);
    expect(headers.location).toBe(`${OUT}?state=a+b%26c%3D%C3%A9`);
    await expectSessionEnded(server, scene);
  });

  it('without a hint leads to the question', async () => {
    const scene = await signInToNotes(server);
    const fields = { client_id: scene.app.clientId, post_logout_redirect_uri: OUT, state: 's' };
    const res = await browserWith(server, scene.cookieValue)
      .get(await addressOf(fields))
      .expect(200);
    expect(res.text).toContain(`<strong>${await emailOfUser(server, scene)}</strong>`);
    expect(hiddenFields(res)).toEqual(fields);
    await expectSessionOpen(server, scene);
  });

  /** The page that sends the user back to the app. Nothing has happened. */
  async function expectStartAgain(scene: SignedIn, sealed: string) {
    const params = toParams({ sealed, id_token_hint: scene.hint });
    const res = await browserWith(server, scene.cookieValue)
      .get(`/end-session?${params.toString()}`)
      .expect(400);
    expect(res.text).toContain('Start again from your app');
    expect(res.headers).not.toHaveProperty('location');
    expect(res.headers).not.toHaveProperty('set-cookie');
    await expectSessionOpen(server, scene);
  }
  const sealedIn = (address: string): string =>
    new URL(address, server.url).searchParams.get('sealed')!;

  it('gives an address that is good for 5 minutes', async () => {
    const scene = await signInToNotes(server);
    const now = Date.now();
    vi.useFakeTimers({ toFake: ['Date'], now });
    const address = await addressOf({ state: 's' });
    vi.setSystemTime(now + 5 * MINUTE);
    await expectStartAgain(scene, sealedIn(address));
    vi.setSystemTime(now + 5 * MINUTE - 1);
    await browserWith(server, scene.cookieValue)
      .get(address)
      .expect(200, /Sign out\?/);
  });

  it('opens only what it has sealed itself', async () => {
    const scene = await signInToNotes(server);
    const sealed = sealedIn(await addressOf({ state: 's' }));
    const own = server.app.get<Envelope>(ENVELOPE);
    const content = (await own.open(sealed, 'end-session')).toString();
    const key = generateKek('aes-kw').key;
    const foreign = createEnvelope({ keks: [{ id: 'k1', mode: 'aes-kw', key, current: true }] });
    for (const bad of [
      'x',
      sealed.slice(0, -4),
      `${sealed}AAAA`,
      await own.seal(content, 'secret:end-session'),
      await foreign.seal(content, 'end-session'),
    ]) {
      await expectStartAgain(scene, bad);
    }
  });

  // Proxies commonly take 8 KB for the first line of a request, and the body may have 10.
  it('refuses what would not fit into an address', async () => {
    const scene = await signInToNotes(server);
    const params = { id_token_hint: scene.hint, client_id: scene.app.clientId };
    const lengths: number[] = [];
    for (const length of [4096, 4500, 5000, 5500, 8500]) {
      const res = await post({ ...params, state: 'x'.repeat(length) });
      if (res.status === 303) lengths.push(String(res.headers.location).length);
      else {
        expect(res.status).toBe(400);
        expect(res.text).toContain('too long');
        expect(res.headers).not.toHaveProperty('location');
      }
    }
    expect(lengths.length).toBeGreaterThanOrEqual(1); // of a state as long as /authorize takes
    expect(lengths.length).toBeLessThan(5);
    expect(Math.max(...lengths)).toBeLessThanOrEqual(8000);
  });

  it('without parameters goes to the plain address', async () => {
    await post({}).expect(303).expect('location', '/end-session');
  });

  it('refuses a repeated parameter at once', async () => {
    const res = await post({ state: ['a', 'b'] }).expect(400);
    expect(res.headers).not.toHaveProperty('location');
  });
});
