import { type ArgumentsHost, Catch, HttpException } from '@nestjs/common';
import {
  type AbstractHttpAdapter,
  BaseExceptionFilter,
  HttpAdapterHost,
  NestFactory,
} from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { AppModule } from './app.module.js';
import type { ServerConfig } from './config.js';
import { migrate } from './db/migrate.js';
import { createPool } from './db/pool.js';

const BODY_LIMIT = '10kb';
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

/**
 * body-parser errors (invalid JSON, body too large, bad encoding...) carry messages that echo
 * parser detail or request headers: answer with the status and a constant body instead. Everything
 * else goes to Nest's default handling (unknown errors stay a 500).
 */
@Catch()
class BodyParserErrorFilter extends BaseExceptionFilter {
  constructor(private readonly adapter: AbstractHttpAdapter) {
    super(adapter);
  }

  override catch(exception: unknown, host: ArgumentsHost): void {
    // The Express adapter wraps body-parser's error as an HttpException with it as `cause`.
    const cause = exception instanceof HttpException ? exception.cause : undefined;
    if (!isParserError(cause)) return super.catch(exception, host);
    this.adapter.reply(host.switchToHttp().getResponse(), INVALID_REQUEST, cause.statusCode);
  }
}

function configure(app: NestExpressApplication, config: ServerConfig): void {
  app.useBodyParser('urlencoded', { extended: false, limit: BODY_LIMIT });
  app.useBodyParser('json', { limit: BODY_LIMIT });
  app.set('trust proxy', config.trustProxyHops);
  app.disable('x-powered-by');
  app.useGlobalFilters(new BodyParserErrorFilter(app.get(HttpAdapterHost).httpAdapter));
}

/** The app, initialized (`app.init()` already ran) but not listening. */
export async function createApp(
  config: ServerConfig,
  options: { logger?: false } = {},
): Promise<NestExpressApplication> {
  const pool = createPool(config.databaseUrl);
  let app: NestExpressApplication;
  try {
    await migrate(pool);
    app = await NestFactory.create<NestExpressApplication>(AppModule.forRoot(config, pool), {
      ...options,
      abortOnError: false, // boot errors reject instead of aborting the process
      bodyParser: false, // Nest's defaults allow 100 kb: only the capped parsers below
    });
  } catch (error) {
    await pool.end();
    throw error;
  }
  try {
    configure(app, config);
    await app.init();
  } catch (error) {
    await app.close(); // ends the pool (DbModule)
    throw error;
  }
  return app;
}
