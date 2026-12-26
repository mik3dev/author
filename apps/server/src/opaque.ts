import { createHash, randomBytes } from 'node:crypto';

/** Codes, cookies, secrets and request ids. */
export function newOpaque(): string {
  return randomBytes(32).toString('base64url');
}

export function sha256Hex(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}
