import { type ArgumentsHost, Catch, type ExceptionFilter } from '@nestjs/common';
import type { Request, Response } from 'express';
import { OAuthError } from '../oauth/errors.js';

/** Protocol errors as RFC 6749 5.2 wants them. For the endpoints that apps call, not browsers. */
@Catch(OAuthError)
export class OAuthErrorFilter implements ExceptionFilter<OAuthError> {
  catch({ code, description }: OAuthError, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const res = http.getResponse<Response>();
    const unauthenticated = code === 'invalid_client';
    if (unauthenticated && http.getRequest<Request>().headers.authorization !== undefined) {
      res.setHeader('WWW-Authenticate', 'Basic realm="author"');
    }
    res.status(unauthenticated ? 401 : 400).json({ error: code, error_description: description });
  }
}
