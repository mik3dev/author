import { join } from 'node:path';
import { type DynamicModule, Module } from '@nestjs/common';
import { APP_GUARD, NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { AuthenticationClientModule, CsrfGuard } from '@mik3dev/nestjs-auth';
import { ApiController } from './api.controller.js';
import { apiAudience, DEMO_CONFIG, type DemoConfig } from './config.js';
import { ErrorPagesFilter } from './error-pages.filter.js';
import { PagesController } from './pages.controller.js';
import { ASSETS_PREFIX, securityHeaders } from './security.js';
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
      imports: [
        // Installs the global guard: every route needs an access token unless it is `@Public()`.
        AuthenticationClientModule.register({
          jwksUrl: `${config.internalIssuerUrl}/.well-known/jwks.json`,
          allowInsecureJwksUrl: config.insecureHttp,
          issuer: config.issuer, // what tokens say, whatever the address of the keys
          audience: apiAudience(config),
          algorithms: ['Ed25519'], // author's RS256 keys, in the same JWKS, are for ID tokens
        }),
      ],
      controllers: [PagesController, ApiController],
      providers: [
        { provide: DEMO_CONFIG, useValue: config },
        { provide: Sessions, useFactory: () => new Sessions() },
        // A post has to come from a page of the demo. It holds for the API too, which only reads
        // today: a POST there would be refused to every other caller, even with a good token. A
        // token in a header needs no such guard, because no browser sends it by itself.
        {
          provide: APP_GUARD,
          useFactory: () => new CsrfGuard({ allowedOrigins: [config.publicUrl] }),
        },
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
