import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpException,
  Logger,
} from '@nestjs/common';
import type { Response } from 'express';
import type { Failure } from './failures.js';

const TITLES = new Map([
  [403, 'Request refused'],
  [404, 'Page not found'],
  [413, 'Request too large'],
]);

/** Every other error as a page that says nothing of the request or of the error. */
@Catch()
export class ErrorPagesFilter implements ExceptionFilter {
  private readonly logger = new Logger('Http');

  catch(exception: unknown, host: ArgumentsHost): void {
    const res = host.switchToHttp().getResponse<Response>();
    const status = exception instanceof HttpException ? exception.getStatus() : 500;
    if (status >= 500) {
      this.logger.error(exception instanceof Error ? exception.stack : String(exception));
    }
    const page: Failure = {
      status,
      title: TITLES.get(status) ?? 'Something went wrong',
      text: 'Go back to the start and try again.',
    };
    res.status(status).render('error', page);
  }
}
