import type { ServerResponse } from 'node:http';
import { describe, expect, it } from 'vitest';
import { securityHeaders } from './security-headers.js';

function headersOf(url: string): Map<string, unknown> {
  const headers = new Map<string, unknown>();
  const res = {
    setHeader: (name: string, value: unknown) => headers.set(name.toLowerCase(), value),
  } as unknown as ServerResponse;
  securityHeaders({ url } as never, res);
  return headers;
}

describe('securityHeaders', () => {
  it('leaves the caching of static files to the static server', () => {
    expect(headersOf('/assets/app.css').get('cache-control')).toBeUndefined();
    expect(headersOf('/setup').get('cache-control')).toBe('no-store');
  });
});
