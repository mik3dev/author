import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { PasswordService } from '@mik3dev/nestjs-auth/password';
import { NestFactory } from '@nestjs/core';
import { ExpressAdapter, type NestExpressApplication } from '@nestjs/platform-express';
import type { NextFunction, Request, Response } from 'express';
import { AppModule } from './app.module.js';
import { AppsRepository } from './apps/apps.repository.js';
import { withRequestAddress } from './audit/request-address.js';
import type { ServerConfig } from './config.js';
import { migrate } from './db/migrate.js';
import { createPool } from './db/pool.js';
import { corsFor } from './http/cors.js';
import { ErrorPagesFilter } from './http/error-pages.filter.js';
import { ASSETS_PREFIX, securityHeaders } from './http/security-headers.js';

const BODY_LIMIT = '10kb';
// One level up from both `src/` and `dist/`.
const VIEWS = join(import.meta.dirname, '..', 'views');
const PUBLIC = join(import.meta.dirname, '..', 'public');

// Docker kills the process 10 seconds after asking it to stop, unless it is told otherwise, as in
// compose.yaml.
const CLOSE_GRACE_MS = 5000;

const PARTIALS = ['app-fields', 'error-summary'];

/** hbs has no types: the instance that Express renders with, for its partials. */
const hbs = createRequire(import.meta.url)('hbs') as {
  registerPartial(name: string, source: string): void;
  registerHelper(name: string, helper: (text: string) => unknown): void;
  handlebars: {
    escapeExpression(text: string): string;
    SafeString: new (html: string) => unknown;
  };
};

/**
 * Text for a narrow column: an email or an action may break after an `@` or a dot, as it may after a
 * hyphen, and not only in the middle of a word.
 */
const breakable = (text: string): unknown => {
  const { escapeExpression, SafeString } = hbs.handlebars;
  // Escaped first. What that writes has neither of the two signs.
  return new SafeString(escapeExpression(text).replace(/[@.]/g, '$&<wbr>'));
};

/**
 * Closing waits for the requests under way, and also for connections that never sent one, which may
 * last for ever. After a time it closes whatever is still open. Nest's `forceCloseConnections` does
 * not wait: it cuts the requests too.
 */
class GracefulAdapter extends ExpressAdapter {
  override async close(): Promise<void> {
    const timer = setTimeout(() => this.httpServer.closeAllConnections(), CLOSE_GRACE_MS);
    await super.close();
    clearTimeout(timer);
  }
}

/** Tells the templates that htmx asked: what it swaps in has to take the focus itself. */
function markBoosted(req: Request, res: Response, next: NextFunction): void {
  res.locals.boosted = req.headers['hx-request'] === 'true';
  next();
}

function configure(app: NestExpressApplication, config: ServerConfig): void {
  // Ahead of Express: static files, parser errors and its own 404 carry the headers too.
  app.getHttpServer().prependListener('request', securityHeaders);
  app.use(corsFor(app.get(AppsRepository)));
  app.useStaticAssets(PUBLIC, { prefix: ASSETS_PREFIX, index: false, redirect: false });
  app.setBaseViewsDir(VIEWS);
  app.setViewEngine('hbs');
  for (const name of PARTIALS) {
    hbs.registerPartial(name, readFileSync(join(VIEWS, 'console', `${name}.hbs`), 'utf8'));
  }
  hbs.registerHelper('breakable', breakable);
  app.setLocal('passwordPolicy', app.get(PasswordService).policy); // for the hints of the forms
  app.use(markBoosted);
  // Errors that reach Express itself never show a stack, whatever NODE_ENV says.
  app.set('env', 'production');
  app.useBodyParser('urlencoded', { extended: false, limit: BODY_LIMIT });
  app.set('trust proxy', config.trustProxyHops);
  // After the parser, which goes on from an event of the socket, and not from here.
  app.use(withRequestAddress);
  app.disable('x-powered-by');
  app.useGlobalFilters(new ErrorPagesFilter());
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
    const module = AppModule.forRoot(config, pool);
    app = await NestFactory.create<NestExpressApplication>(module, new GracefulAdapter(), {
      ...options,
      abortOnError: false, // boot errors reject instead of aborting the process
      bodyParser: false, // Nest's defaults allow 100 kb: only the capped parser below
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
