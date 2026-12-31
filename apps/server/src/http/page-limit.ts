import type { ExecutionContext } from '@nestjs/common';
import type { ThrottlerOptions } from '@nestjs/throttler';
import type { Request } from 'express';

/**
 * Whether a browser asks without anybody going there: for an image, a frame or a script's request
 * inside a page, or for a page that it prefetches. Such a page may be anybody's. Clients that are no
 * browser do not say.
 */
function isEmbedded(context: ExecutionContext): boolean {
  const { headers } = context.switchToHttp().getRequest<Request>();
  const destination = headers['sec-fetch-dest'];
  if (headers['sec-purpose'] !== undefined) return true; // the destination of a prefetch is `document`
  return destination !== undefined && destination !== 'document';
}

/**
 * For `@Throttle`: so many requests per minute and address, for all the routes of `name` together
 * (the default key has the name of the handler). And as many again for embedded requests, or a page
 * of another site full of images pointing here would keep everybody at the address of its reader
 * from opening these. They are not refused: an app that asks with `prompt=none` in a hidden frame
 * gets its `login_required` that way.
 */
export const pageLimit = (
  name: string,
  limit: number,
): { default: Pick<ThrottlerOptions, 'limit' | 'ttl' | 'generateKey'> } => ({
  default: {
    limit,
    ttl: 60_000,
    generateKey: (context: ExecutionContext, address: string) =>
      `${name}-${isEmbedded(context) ? 'embedded-' : ''}${address}`,
  },
});

/** For the pages that only read: far more than people need, also many of them at one address. */
export const PAGE_LIMIT = 600;
