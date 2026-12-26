import type { Response } from 'express';
import { describe, expect, it } from 'vitest';
import { securityHeaders, setFormTargets } from './security-headers.js';

function response(path = '/setup') {
  const headers = new Map<string, unknown>();
  const res = {
    setHeader: (name: string, value: unknown) => headers.set(name.toLowerCase(), value),
    getHeader: (name: string) => headers.get(name.toLowerCase()),
  } as unknown as Response;
  securityHeaders({ path } as never, res, () => {});
  return { res, header: (name: string) => headers.get(name) };
}

const formAction = (csp: unknown) => /form-action ([^;]*)/.exec(String(csp))?.[1];

describe('setFormTargets', () => {
  it.each([
    ['https://app.example.com/callback?x=1', "'self' https://app.example.com"],
    ['http://127.0.0.1:8123/cb', "'self' http://127.0.0.1:8123"],
    ['com.example.app:/callback', "'self' com.example.app:"],
  ])('%s', (uri, expected) => {
    const { res, header } = response();
    setFormTargets(res, uri);
    expect(formAction(header('content-security-policy'))).toBe(expected);
    expect(header('content-security-policy')).toContain("frame-ancestors 'none'");
  });
});

describe('securityHeaders', () => {
  it('leaves the caching of static files to the static server', () => {
    expect(response('/assets/app.css').header('cache-control')).toBeUndefined();
    expect(response('/setup').header('cache-control')).toBe('no-store');
  });
});
