import { describe, expect, it } from 'vitest';
import { checkResource, sentOnce } from './params.js';

const invalidRequest = expect.objectContaining({ code: 'invalid_request' });
const invalidTarget = expect.objectContaining({ code: 'invalid_target' });
const API = 'https://api.example';

describe('sentOnce', () => {
  it.each([
    ['a=1&b=2', 'a=1&b=2'],
    ['a=&b=2&c', 'b=2'],
    ['a=&a=1&a=', 'a=1'],
    ['', ''],
  ])('reads "%s" as "%s"', (query, expected) =>
    expect(sentOnce(new URLSearchParams(query)).toString()).toBe(expected),
  );

  it.each(['a=1&a=1', 'a=1&b=2&a=3', 'resource=x&resource=x'])('refuses "%s"', query =>
    expect(() => sentOnce(new URLSearchParams(query))).toThrow(invalidRequest),
  );
});

describe('checkResource', () => {
  const check = (query: string, audience: string | null) => () =>
    checkResource(new URLSearchParams(query), { audience });

  it('accepts the audience of the app, or nothing', () => {
    expect(check(`resource=${API}`, API)).not.toThrow();
    expect(check('', API)).not.toThrow();
    expect(check('', null)).not.toThrow();
  });

  it('refuses any other, and any at all when the app has no audience', () => {
    expect(check(`resource=${API}/`, API)).toThrow(invalidTarget);
    expect(check(`resource=${API}`, null)).toThrow(invalidTarget);
  });
});
