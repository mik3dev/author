import {
  type ArgumentsHost,
  Catch,
  type ExceptionFilter,
  HttpException,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';
import type { Request, Response } from 'express';
import { DatabaseError } from 'pg';
import { appEndpointOf } from './cors.js';

const INVALID_REQUEST = { message: 'invalid request' } as const;

interface PageText {
  title: string;
  text: string;
}

const TEXTS = new Map<number, PageText>([
  [400, { title: 'Bad request', text: 'The server could not understand the request.' }],
  [401, { title: 'You are signed out', text: 'Sign in and try again.' }],
  [
    403,
    {
      title: 'Request refused',
      text: 'You have no access to this page, or it is out of date. Reload it and try again.',
    },
  ],
  [404, { title: 'Page not found', text: 'There is nothing at this address.' }],
  [409, { title: 'Nothing was done', text: 'Something changed meanwhile. Go back and try again.' }],
  [413, { title: 'Request too large', text: 'The data sent is too large.' }],
  [415, { title: 'Unsupported format', text: 'The server cannot read this kind of data.' }],
  // The longest that any limit blocks: how long this one does would tell which one was hit.
  [429, { title: 'Too many requests', text: 'Wait 15 minutes, then try again.' }],
]);
const UNEXPECTED: PageText = { title: 'Something went wrong', text: 'Try again in a moment.' };

/** An error whose page says more than the text of its status. Never put user input in it. */
export class PageException extends HttpException {
  constructor(
    status: number,
    readonly page: PageText,
  ) {
    super(page.title, status);
  }
}

/** Sends a browser that is not signed in to the login page. */
export class SignInRedirect extends UnauthorizedException {
  /** `to` is an address of the login in our code, never one that was sent. */
  constructor(readonly to = '/login') {
    super();
  }
}

const textOf = (exception: unknown, status: number): PageText =>
  exception instanceof PageException ? exception.page : (TEXTS.get(status) ?? UNEXPECTED);

/** What an app reads, for an error that has no code of its own. */
function oauthCodeOf(status: number): string {
  if (status === 429) return 'temporarily_unavailable';
  return status >= 500 ? 'server_error' : 'invalid_request';
}

/**
 * What the log says of an error, and its stack. One of Postgres goes without its message, which can
 * quote a value, such as an email. `detail` and `where`, which can hold a row, are never logged.
 */
function logged(error: unknown): [message: string, stack: string | undefined] {
  const { message, stack = '' } = error instanceof Error ? error : new Error(String(error));
  if (!(error instanceof DatabaseError)) return [message, stack];
  const { code, constraint } = error;
  const text = `Postgres error ${code}${constraint === undefined ? '' : ` (${constraint})`}`;
  // A stack begins with the message, which may have several lines.
  const at = stack.indexOf(message);
  return [text, at < 0 ? text : `${text}${stack.slice(at + message.length)}`];
}

/**
 * Every error as a page for browsers, or as one constant body for everything else: neither
 * repeats anything of the request or of the error. The endpoints that apps call have the errors of
 * OAuth, whatever the request accepts.
 */
@Catch()
export class ErrorPagesFilter implements ExceptionFilter {
  private readonly logger = new Logger('Http');

  catch(exception: unknown, host: ArgumentsHost): void {
    const http = host.switchToHttp();
    const res = http.getResponse<Response>();
    // Nest's Express adapter already turned the body parser's errors into HttpExceptions.
    const status = exception instanceof HttpException ? exception.getStatus() : 500;
    // One with a page of its own is not a failure: whoever throws it logs what there is to say.
    if (status >= 500 && !(exception instanceof PageException)) this.log(exception);
    if (res.headersSent) {
      res.destroy(); // half a response must not look like a whole one
      return;
    }
    if (exception instanceof SignInRedirect) {
      res.redirect(303, exception.to);
      return;
    }
    const req = http.getRequest<Request>();
    if (appEndpointOf(req) !== undefined) {
      res.setHeader('Cache-Control', 'no-store');
      res.status(status).json({ error: oauthCodeOf(status) });
      return;
    }
    const { headers, method } = req;
    // htmx asks with `Accept: */*`, and swaps what it gets into the page.
    const htmx = headers['hx-request'] === 'true';
    if (!htmx && !headers.accept?.includes('text/html')) {
      res.status(status).json(INVALID_REQUEST);
      return;
    }
    // The address bar must keep a URL that a reload can get, and that of a form post is not one.
    if (htmx && method !== 'GET' && method !== 'HEAD') res.setHeader('HX-Push-Url', 'false');
    this.page(res, status, textOf(exception, status));
  }

  private page(res: Response, status: number, text: PageText): void {
    res.setHeader('Cache-Control', 'no-store');
    // A copy: Express and hbs write into the object they render.
    const signIn = status === 401;
    res.status(status).render('error', { ...text, signIn }, (error, html) => {
      if (!error) {
        res.send(html);
        return;
      }
      this.log(error);
      res.type('text').send(UNEXPECTED.title);
    });
  }

  private log(error: unknown): void {
    this.logger.error(...logged(error));
  }
}
