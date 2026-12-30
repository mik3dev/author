import { Controller, Get, UseFilters } from '@nestjs/common';
import { BaseExceptionFilter } from '@nestjs/core';
import { CurrentUser, type JwtPayload } from '@mik3dev/nestjs-auth';

/**
 * The demo as an API: a separate thing from its pages, that knows nothing of their sessions. It
 * takes access tokens of author for this audience, from any app. Nothing here says so: the global
 * guard of `AuthenticationClientModule` checks every route that is not marked `@Public()`.
 *
 * Before you copy this: the guard says that the token is good, not what it may do.
 * - `sub` is not always a person. In a token that an app got for itself it is the app's client id.
 * - Nobody checks the scope here. A route that needs one has to look at `token.scope`.
 */
@Controller('api')
@UseFilters(BaseExceptionFilter) // the JSON of Nest: the pages of the demo are for people
export class ApiController {
  @Get('hello')
  hello(@CurrentUser() token: JwtPayload): Record<'hello' | 'client', unknown> {
    return { hello: token.sub, client: token.client_id };
  }
}
