import { randomBytes } from 'node:crypto';
import {
  Controller,
  type DynamicModule,
  Get,
  Global,
  Inject,
  Logger,
  Module,
  Res,
} from '@nestjs/common';
import { APP_GUARD, Reflector } from '@nestjs/core';
import { ThrottlerModule } from '@nestjs/throttler';
import { AuthenticationModule, MemoryTokenRevocationStore, Public } from '@mik3dev/nestjs-auth';
import { ENVELOPE, type Envelope, EnvelopeModule } from '@mik3dev/nestjs-auth/envelope';
import { PasswordModule } from '@mik3dev/nestjs-auth/password';
import type { Response } from 'express';
import type { Pool, QueryConfig } from 'pg';
import { AppsRepository } from './apps/apps.repository.js';
import { AppsService } from './apps/apps.service.js';
import { SERVER_CONFIG, type ServerConfig } from './config.js';
import { HomeController } from './console/home.controller.js';
import { DbModule, PG_POOL } from './db/pool.js';
import { AuthorizeController } from './http/authorize.controller.js';
import { CsrfGuard } from './http/csrf.guard.js';
import { DbKeyStore } from './keys/db-key-store.js';
import { openOrCreateSecret } from './keys/sealed-secrets.js';
import { AuthorizationFlow } from './login/authorization-flow.js';
import { LoginController } from './login/login.controller.js';
import { SetupController } from './setup/setup.controller.js';
import { SetupService } from './setup/setup.service.js';
import { AdminGuard } from './sso/admin.guard.js';
import { SsoService } from './sso/sso.service.js';
import { CodeStore } from './tokens/code-store.js';
import { UsersRepository } from './users/users.repository.js';

// `query_timeout` is read per query by pg, but @types/pg only declares it on the client.
const PING: QueryConfig & { query_timeout: number } = { text: 'SELECT 1', query_timeout: 2000 };

@Public()
@Controller()
class HealthController {
  private readonly logger = new Logger('Health');

  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  @Get('healthz')
  async health(@Res({ passthrough: true }) res: Response): Promise<{ ok: boolean }> {
    try {
      await this.pool.query(PING);
    } catch (error) {
      // The code only: the message may name the host or the user.
      const code = (error as { code?: unknown }).code;
      this.logger.warn(`Postgres did not answer${typeof code === 'string' ? ` (${code})` : ''}`);
      // Not thrown: errors get the constant body or an error page.
      res.status(503);
      return { ok: false };
    }
    return { ok: true };
  }
}

// Per address. Applied only where a route asks for ThrottlerGuard; the login routes set their own
// numbers. No rate-limit headers: they would tell which limit was hit.
const throttlerModule = (): DynamicModule =>
  ThrottlerModule.forRoot({ setHeaders: false, throttlers: [{ ttl: 60_000, limit: 5 }] });

// Global guards run in the order listed: a forged post is refused before the session is read.
// Rate limits are route guards, which Nest runs later, but only public routes have them, and
// AdminGuard lets those through without touching the database.
const guards = ({ issuer }: ServerConfig) => [
  {
    provide: APP_GUARD,
    inject: [Reflector],
    useFactory: (reflector: Reflector) => new CsrfGuard(reflector, issuer),
  },
  { provide: APP_GUARD, useClass: AdminGuard },
];

// A key verifies for this long after the last token it signed has expired.
const RETIRE_MARGIN_SEC = 300;

/** Opens the signing keys once, for the library and for whoever signs or rotates. */
@Global()
@Module({})
class KeysModule {
  static forRoot({ accessSec, idSec }: ServerConfig['ttl']): DynamicModule {
    const retireAfterMs = {
      access: (accessSec + RETIRE_MARGIN_SEC) * 1000,
      id: (idSec + RETIRE_MARGIN_SEC) * 1000,
    };
    return {
      module: KeysModule,
      providers: [
        {
          provide: DbKeyStore,
          inject: [PG_POOL, ENVELOPE],
          useFactory: (pool: Pool, envelope: Envelope) =>
            DbKeyStore.open(pool, envelope, { retireAfterMs }),
        },
      ],
      exports: [DbKeyStore],
    };
  }
}

const envelopeModule = (config: ServerConfig): DynamicModule =>
  EnvelopeModule.register({
    keks: [{ id: 'k1', mode: 'aes-kw', key: config.kek, current: true }],
  });

const passwordModule = (config: ServerConfig): DynamicModule =>
  PasswordModule.registerAsync({
    inject: [PG_POOL, ENVELOPE],
    useFactory: async (pool: Pool, envelope: Envelope) => ({
      hasher: {
        passes: 3,
        peppers: [
          {
            id: 'p1',
            // The module zeroes it once the hasher has its own copy.
            secret: await openOrCreateSecret(pool, envelope, 'password-pepper:p1', () =>
              randomBytes(32),
            ),
            current: true,
          },
        ],
      },
      breachCheck: config.hibp ? {} : false,
    }),
  });

const authenticationModule = ({ issuer, ttl }: ServerConfig): DynamicModule =>
  AuthenticationModule.registerAsync({
    inject: [DbKeyStore],
    useFactory: (store: DbKeyStore) => ({
      keyStore: store.access,
      issuer,
      audience: issuer,
      accessTokenExpiresIn: ttl.accessSec,
      refreshTokenExpiresIn: ttl.refreshSec,
      sessionMaxAge: ttl.refreshMaxSec,
      globalGuard: false,
      // ponytail: revoked tokens and refresh tokens (the library's default store) are lost on
      // restart, until the Postgres stores replace them.
      revocationStore: new MemoryTokenRevocationStore(),
    }),
  });

@Module({})
export class AppModule {
  static forRoot(config: ServerConfig, pool: Pool): DynamicModule {
    return {
      module: AppModule,
      imports: [
        DbModule.forRoot(pool),
        envelopeModule(config),
        KeysModule.forRoot(config.ttl),
        passwordModule(config),
        authenticationModule(config),
        throttlerModule(),
      ],
      controllers: [
        HealthController,
        SetupController,
        AuthorizeController,
        LoginController,
        HomeController,
      ],
      providers: [
        { provide: SERVER_CONFIG, useValue: config },
        ...guards(config),
        UsersRepository,
        SetupService,
        SsoService,
        AppsRepository,
        AppsService,
        CodeStore,
        AuthorizationFlow,
      ],
    };
  }
}
