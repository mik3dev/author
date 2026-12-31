import type { ExecutionContext } from '@nestjs/common';
import type { ThrottlerOptions } from '@nestjs/throttler';
import type { Request } from 'express';
import { otherSiteOf } from './cors.js';

/**
 * Who makes a browser ask. `embedded`: a page that has us as an image or a frame, or that fetches or
 * prefetches us. Another site: a page of it sends the browser here, and it can do so in a loop
 * without anybody clicking. Empty for the rest.
 */
function sourceOf({ headers }: Request): string {
  if (headers['sec-purpose'] !== undefined) return 'embedded-'; // its destination is `document`
  const destination = headers['sec-fetch-dest'];
  if (destination !== undefined && destination !== 'document') return 'embedded-';
  const site = otherSiteOf(headers);
  return site === undefined ? '' : `${site}-`;
}

/**
 * For `@Throttle`: so many requests per minute and address, for all the routes of `name` together
 * (the default key has the name of the handler). And as many again for each of the sources above, or
 * a page of another site would keep everybody at the address of its reader from opening these. They
 * are not refused: an app that asks with `prompt=none` in a hidden frame gets its `login_required`
 * that way.
 *
 * Known limit: a login or a logout that starts in an app also comes from another site, so such a page
 * can still hold those up. It cannot do that to the pages opened here.
 */
export const pageLimit = (
  name: string,
  limit: number,
): { default: Pick<ThrottlerOptions, 'limit' | 'ttl' | 'generateKey'> } => ({
  default: {
    limit,
    ttl: 60_000,
    generateKey: (context: ExecutionContext, address: string) =>
      `${name}-${sourceOf(context.switchToHttp().getRequest<Request>())}${address}`,
  },
});

/** For the pages that only read: far more than people need, also many of them at one address. */
export const PAGE_LIMIT = 600;
