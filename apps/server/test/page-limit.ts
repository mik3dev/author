import request from 'supertest';
import { expect } from 'vitest';
import type { TestServer } from './harness.js';

type Route = [method: 'get' | 'post', path: string];

const LIMIT = 600;
const TURN = 100;

// In the order in which they spend: what other sites can cause must not use up what comes last, or
// they would keep the people at an address from opening the page themselves.
const SOURCES = {
  embedded: { 'sec-fetch-dest': 'image', 'sec-fetch-site': 'cross-site' },
  'led there by another site': { 'sec-fetch-dest': 'document', 'sec-fetch-site': 'cross-site' },
  'led there by a sibling site': { 'sec-fetch-dest': 'document', 'sec-fetch-site': 'same-site' },
  'our own page': { 'sec-fetch-dest': 'document', 'sec-fetch-site': 'same-origin' },
};

/** That these routes share the budget of a page, one for each of the sources above. */
export async function expectPageLimit(
  { address: server, url }: Pick<TestServer, 'address' | 'url'>,
  address: string,
  routes: Route[],
): Promise<void> {
  const ask = async ([method, path]: Route, source: Record<string, string>): Promise<number> => {
    const headers = {
      accept: 'text/html',
      origin: url,
      'x-forwarded-for': address,
      ...source,
    };
    return (await request(server)[method](path).set(headers).redirects(0)).status;
  };
  for (const [name, source] of Object.entries(SOURCES)) {
    // Most forms of other sites are refused before they count.
    const open = name === 'our own page' ? routes : routes.filter(([method]) => method === 'get');
    // In turns: a burst of them all would not fit in the queue of new connections.
    for (let sent = 0; sent < LIMIT; sent += TURN) {
      const turn = Array.from({ length: TURN }, (_, i) => ask(open[i % open.length]!, source));
      expect(await Promise.all(turn)).not.toContain(429);
    }
    for (const route of open) expect(await ask(route, source), `${route}, ${name}`).toBe(429);
  }
}
