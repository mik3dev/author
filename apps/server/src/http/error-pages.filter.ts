import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpException,
  Logger,
} from '@nestjs/common';
import type { Request, Response } from 'express';

const INVALID_REQUEST = { message: 'invalid request' } as const;

// Adapted from the library example's `src/http-errors.ts`.
// body-parser's error types (http-errors `type`): parse / size / verify failures, but also an
// unsupported encoding or charset, an aborted or mis-sized request. Their messages echo request
// headers ("unsupported content encoding \"br-x\""), so every one gets the constant body.
const PARSER_ERROR_TYPES = new Set([
  'charset.unsupported',
  'encoding.unsupported',
  'parameters.too.many',
  'request.aborted',
  'request.size.invalid',
  'stream.encoding.set',
  'stream.not.readable',
]);

type ParserError = { statusCode: number };
const isParserError = (e: unknown): e is ParserError =>
  typeof e === 'object' &&
  e !== null &&
  'type' in e &&
  typeof e.type === 'string' &&
  (e.type.startsWith('entity.') || PARSER_ERROR_TYPES.has(e.type)) &&
  'statusCode' in e &&
  typeof e.statusCode === 'number';

const TEXTS = new Map<number, { title: string; text: string }>([
  [400, { title: 'Bad request', text: 'The server could not understand the request.' }],
  [403, { title: 'Request refused', text: 'Reload the page and try again.' }],
  [404, { title: 'Page not found', text: 'There is nothing at this address.' }],
  [413, { title: 'Request too large', text: 'The data sent is too large.' }],
  [415, { title: 'Unsupported format', text: 'The server cannot read this kind of data.' }],
  [429, { title: 'Too many requests', text: 'Wait a minute and try again.' }],
]);
const UNEXPECTED = { title: 'Something went wrong', text: 'Try again in a moment.' };

function statusOf(exception: unknown): number {
  if (!(exception instanceof HttpException)) return 500;
  // The Express adapter wraps body-parser's error as an HttpException with it as `cause`.
  return isParserError(exception.cause) ? exception.cause.statusCode : exception.getStatus();
}

/**
 * Every error as a page for browsers, or as one constant body for everything else: neither
 * repeats anything of the request or of the error.
 */
@Catch()
export class ErrorPagesFilter implements ExceptionFilter {
  private readonly logger = new Logger('Http');

  catch(exception: unknown, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const res = http.getResponse<Response>();
    const status = statusOf(exception);
    if (!(exception instanceof HttpException)) this.log(exception);
    if (res.headersSent) {
      res.end();
      return;
    }
    if (!http.getRequest<Request>().headers.accept?.includes('text/html')) {
      res.status(status).json(INVALID_REQUEST);
      return;
    }
    this.page(res, status);
  }

  private page(res: Response, status: number): void {
    res.setHeader('Cache-Control', 'no-store');
    res.status(status).render('error', TEXTS.get(status) ?? UNEXPECTED, (error, html) => {
      if (!error) {
        res.send(html);
        return;
      }
      this.log(error);
      res.type('text').send(UNEXPECTED.title);
    });
  }

  private log(error: unknown): void {
    const { message, stack } = error instanceof Error ? error : new Error(String(error));
    this.logger.error(message, stack);
  }
}
