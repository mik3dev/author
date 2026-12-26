import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpException,
  Logger,
} from '@nestjs/common';
import type { Request, Response } from 'express';

const INVALID_REQUEST = { message: 'invalid request' } as const;

const TEXTS = new Map<number, { title: string; text: string }>([
  [400, { title: 'Bad request', text: 'The server could not understand the request.' }],
  [403, { title: 'Request refused', text: 'Reload the page and try again.' }],
  [404, { title: 'Page not found', text: 'There is nothing at this address.' }],
  [413, { title: 'Request too large', text: 'The data sent is too large.' }],
  [415, { title: 'Unsupported format', text: 'The server cannot read this kind of data.' }],
  [429, { title: 'Too many requests', text: 'Wait a minute and try again.' }],
]);
const UNEXPECTED = { title: 'Something went wrong', text: 'Try again in a moment.' };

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
    // Nest's Express adapter already turned the body parser's errors into HttpExceptions.
    const status = exception instanceof HttpException ? exception.getStatus() : 500;
    if (status >= 500) this.log(exception);
    if (res.headersSent) {
      res.destroy(); // half a response must not look like a whole one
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
    // A copy: Express and hbs write into the object they render.
    const page = { ...(TEXTS.get(status) ?? UNEXPECTED) };
    res.status(status).render('error', page, (error, html) => {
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
