import type { NestExpressApplication } from '@nestjs/platform-express';
import type { Express } from 'express';

/** What Express runs, in order: the routes, and everything else. */
export const layersOf = (app: NestExpressApplication) =>
  (app.getHttpAdapter().getInstance() as Express).router.stack;

/** Every registered route, as `METHOD /path`. */
export const routesOf = (app: NestExpressApplication): string[] =>
  layersOf(app)
    .flatMap(({ route }) => (route ? [route] : []))
    .flatMap(route => route.stack.map(({ method }) => `${method.toUpperCase()} ${route.path}`));

/** Every route of the console that is not a GET, sorted. */
export const writingRoutes = (app: NestExpressApplication): string[] =>
  routesOf(app)
    .filter(route => !route.startsWith('GET ') && / \/console(\/|$)/.test(route))
    .sort();
