import { join } from 'node:path';
import { type DynamicModule, Module } from '@nestjs/common';
import { APP_GUARD, NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { DEMO_CONFIG, type DemoConfig } from './config.js';
import { ErrorPagesFilter } from './error-pages.filter.js';
import { PagesController } from './pages.controller.js';
import { ASSETS_PREFIX, CsrfGuard, securityHeaders } from './security.js';
import { Sessions } from './sessions.js';

const BODY_LIMIT = '10kb';
// One level up from both `src/` and `dist/`.
const VIEWS = join(import.meta.dirname, '..', 'views');
const PUBLIC = join(import.meta.dirname, '..', 'public');

@Module({})
class DemoModule {
  static forRoot(config: DemoConfig): DynamicModule {
    return {
      module: DemoModule,
      controllers: [PagesController],
      providers: [
        { provide: DEMO_CONFIG, useValue: config },
        { provide: Sessions, useFactory: () => new Sessions() },
        { provide: APP_GUARD, useFactory: () => new CsrfGuard(config.publicUrl) },
      ],
    };
  }
}

/** The app, initialized (`app.init()` already ran) but not listening. */
export async function createApp(
  config: DemoConfig,
  options: { logger?: false } = {},
): Promise<NestExpressApplication> {
  const app = await NestFactory.create<NestExpressApplication>(DemoModule.forRoot(config), {
    ...options,
    abortOnError: false, // boot errors reject instead of aborting the process
    bodyParser: false, // Nest's defaults allow 100 kb: only the capped parser below
  });
  // Ahead of Express: static files, parser errors and its own 404 carry the headers too.
  app.getHttpServer().prependListener('request', securityHeaders(config.issuer));
  app.useStaticAssets(PUBLIC, { prefix: ASSETS_PREFIX, index: false, redirect: false });
  app.setBaseViewsDir(VIEWS);
  app.setViewEngine('hbs');
  app.setLocal('issuer', config.issuer); // every page names the server it talks to
  app.set('env', 'production'); // errors that reach Express itself never show a stack
  app.useBodyParser('urlencoded', { extended: false, limit: BODY_LIMIT });
  app.disable('x-powered-by');
  app.useGlobalFilters(new ErrorPagesFilter());
  await app.init();
  return app;
}
