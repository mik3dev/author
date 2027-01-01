import { parse } from 'node:querystring';
import type { Request } from 'express';
import { OAuthError } from '../oauth/errors.js';
import { sentOnce } from '../oauth/params.js';

/** A form field, only when it appears exactly once: a repeated one counts as missing. */
export function formField(body: unknown, name: string): string | undefined {
  if (typeof body !== 'object' || body === null || !Object.hasOwn(body, name)) return undefined;
  const value: unknown = (body as Record<string, unknown>)[name];
  return typeof value === 'string' ? value : undefined;
}

const rawQueryOf = ({ originalUrl }: Request): string => {
  const start = originalUrl.indexOf('?');
  return start === -1 ? '' : originalUrl.slice(start + 1);
};

/** All of the query, for `formField`: Express's parser drops what comes after 1,000 parameters. */
export const queryOf = (req: Request): object =>
  parse(rawQueryOf(req), undefined, undefined, { maxKeys: 0 });

/**
 * The OAuth parameters of a request: the query of a GET, only the form of a POST. Repeated ones stay
 * repeated, so that the protocol rules can refuse them.
 */
export function paramsOf(req: Request): URLSearchParams {
  if (req.method !== 'POST') {
    // The raw query: Express's parser would merge or rename some names.
    return new URLSearchParams(rawQueryOf(req));
  }
  // The parser makes a string of each value, or an array when the name is repeated. Forms are all
  // that it reads: for any other body there is nothing here.
  const form = (req.body ?? {}) as Record<string, string | string[]>;
  const entries = Object.entries(form).flatMap(([name, value]) =>
    [value].flat().map((item): [string, string] => [name, item]),
  );
  return new URLSearchParams(entries);
}

/** The parameters of an endpoint that apps post a form to, each of them once. */
export function formParams(req: Request): URLSearchParams {
  if (!req.is('application/x-www-form-urlencoded')) {
    throw new OAuthError('invalid_request', 'The body must be form-encoded.');
  }
  return sentOnce(paramsOf(req));
}
