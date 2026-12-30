import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  UnauthorizedException,
} from '@nestjs/common';
import { fromBearerHeader } from '@mik3dev/nestjs-auth';
import type { Request, Response } from 'express';

// GAP(G1): the library's guards answer 401 without the `WWW-Authenticate` that OAuth 2.1 5.3.1
// requires. This adds it, and changes nothing else of the answer.

/** For the API only: a page has no use for a challenge. */
@Catch(UnauthorizedException)
export class BearerChallengeFilter implements ExceptionFilter<UnauthorizedException> {
  catch(exception: UnauthorizedException, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const res = http.getResponse<Response>();
    // GAP(G19): not always true. The guard gives the same 401 to a good token while it cannot fetch
    // the keys of author, and up to 30 seconds longer. Nothing here can tell the two apart.
    //
    // An error is named only when there was a token: a client that sent none may just not know that
    // it needs one (RFC 6750 3.1).
    const refused = fromBearerHeader(http.getRequest<Request>()) !== undefined;
    res.setHeader('WWW-Authenticate', refused ? 'Bearer error="invalid_token"' : 'Bearer');
    res.status(exception.getStatus()).json(exception.getResponse());
  }
}
