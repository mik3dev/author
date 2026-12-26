import { Controller, Get, UseFilters } from '@nestjs/common';
import { CurrentUser, type JwtPayload } from '@mik3dev/nestjs-auth';
import { BearerChallengeFilter } from './bearer-challenge.filter.js';

/**
 * The demo as an API: a separate thing from its pages, that knows nothing of their sessions. It
 * takes access tokens of author for this audience, from any app. Nothing here says so: the global
 * guard of `AuthenticationClientModule` checks every route that is not marked `@Public()`.
 */
@Controller('api')
@UseFilters(BearerChallengeFilter)
export class ApiController {
  @Get('hello')
  hello(@CurrentUser() token: JwtPayload): Record<'hello' | 'client', unknown> {
    return { hello: token.sub, client: token.client_id };
  }
}
