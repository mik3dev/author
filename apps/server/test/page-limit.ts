import request from 'supertest';
import { expect } from 'vitest';
import type { TestServer } from './harness.js';

type Route = [method: 'get' | 'post', path: string];

const LIMIT = 600;
const TURN = 100;

/**
 * That these routes share the budget of a page, and that what another page embeds has its own: it
 * must not keep the people at `address` from opening the page themselves.
 */
export async function expectPageLimit(
  { address: server, url }: Pick<TestServer, 'address' | 'url'>,
  address: string,
  routes: Route[],
): Promise<void> {
  const ask = async ([method, path]: Route, destination?: string): Promise<number> => {
    const headers = {
      accept: 'text/html',
      origin: url,
      'x-forwarded-for': address,
      ...(destination !== undefined && { 'sec-fetch-dest': destination }),
    };
    return (await request(server)[method](path).set(headers).redirects(0)).status;
  };
  for (const destination of ['image', 'document']) {
    // In turns: a burst of them all would not fit in the queue of new connections.
    for (let sent = 0; sent < LIMIT; sent += TURN) {
      const turn = Array.from({ length: TURN }, (_, i) =>
        ask(routes[i % routes.length]!, destination),
      );
      expect(await Promise.all(turn)).not.toContain(429);
    }
    for (const route of routes) expect(await ask(route, destination), route.join(' ')).toBe(429);
  }
}
