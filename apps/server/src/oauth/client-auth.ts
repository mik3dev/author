import { OAuthError } from './errors.js';

export interface ClientAuth {
  clientId: string;
  secret?: string;
  method: 'basic' | 'post' | 'none';
}

const BASIC = /^basic +([A-Za-z0-9+/]+={0,2})$/i;
const CONTROL_CHARACTER = /\p{Cc}/u;

/** Reads who the client says it is; checking the secret is the caller's job. */
export function parseClientAuth(
  authorization: string | undefined,
  body: URLSearchParams,
): ClientAuth {
  const clientId = singleParam(body, 'client_id');
  const secret = singleParam(body, 'client_secret');
  if (authorization === undefined) {
    if (!clientId) throw new OAuthError('invalid_client', 'The client_id is missing.');
    return secret ? { clientId, secret, method: 'post' } : { clientId, method: 'none' };
  }
  const basic = parseBasic(authorization);
  if (secret) {
    throw new OAuthError('invalid_request', 'Use only one client authentication method.');
  }
  if (clientId && clientId !== basic.clientId) {
    throw new OAuthError('invalid_request', 'The two client_id values differ.');
  }
  return { ...basic, method: 'basic' };
}

/** An empty value counts as omitted (RFC 6749 3.2). */
function singleParam(body: URLSearchParams, name: string): string | undefined {
  const values = body.getAll(name);
  if (values.length > 1) {
    throw new OAuthError('invalid_request', 'A client authentication parameter is repeated.');
  }
  return values[0] ? printable(values[0]) : undefined;
}

// Postgres rejects NUL in text, so it must not reach the client lookup.
function printable(value: string): string {
  if (CONTROL_CHARACTER.test(value)) {
    throw new OAuthError('invalid_client', 'The client credentials contain control characters.');
  }
  return value;
}

function parseBasic(authorization: string): { clientId: string; secret: string } {
  const encoded = BASIC.exec(authorization)?.[1];
  // `Buffer.from` ignores what it cannot decode, so the shape is checked first.
  if (!encoded || encoded.length % 4 !== 0) throw malformed();
  const decoded = Buffer.from(encoded, 'base64').toString('utf8');
  const colon = decoded.indexOf(':');
  if (colon < 1) throw malformed();
  return {
    clientId: printable(formDecode(decoded.slice(0, colon))),
    secret: printable(formDecode(decoded.slice(colon + 1))),
  };
}

// RFC 6749 2.3.1: both halves are form-encoded before being joined.
function formDecode(value: string): string {
  try {
    return decodeURIComponent(value.replaceAll('+', ' '));
  } catch (error) {
    if (error instanceof URIError) throw malformed();
    throw error;
  }
}

function malformed(): OAuthError {
  return new OAuthError('invalid_client', 'The Authorization header is not valid Basic.');
}
