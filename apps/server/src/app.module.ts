import { randomBytes } from 'node:crypto';
import {
  Controller,
  type DynamicModule,
  Get,
  Global,
  Inject,
  Logger,
  Module,
  Redirect,
  Res,
} from '@nestjs/common';
import { APP_GUARD, Reflector } from '@nestjs/core';
import { ThrottlerModule } from '@nestjs/throttler';
import { AuthenticationModule, Public } from '@mik3dev/nestjs-auth';
import { ENVELOPE, type Envelope, EnvelopeModule } from '@mik3dev/nestjs-auth/envelope';
import { PasswordModule } from '@mik3dev/nestjs-auth/password';
import type { Response } from 'express';
import type { Pool } from 'pg';
import { ActivityController } from './account/activity.controller.js';
import { AppsRepository } from './apps/apps.repository.js';
import { AppsService } from './apps/apps.service.js';
import { AuditModule } from './audit/audit.module.js';
import { AuditReader } from './audit/audit.reader.js';
import { AuditExport } from './audit/export.js';
import { SERVER_CONFIG, type ServerConfig } from './config.js';
import { AppsController } from './console/apps.controller.js';
import { AuditController } from './console/audit.controller.js';
import { HomeController } from './console/home.controller.js';
import { KeysController } from './console/keys.controller.js';
import { UsersController } from './console/users.controller.js';
import { DbModule, limited, PG_POOL } from './db/pool.js';
import { Pruner } from './db/prune.js';
import { AuthorizeController } from './http/authorize.controller.js';
import { CsrfGuard } from './http/csrf.guard.js';
import { DiscoveryController } from './http/discovery.controller.js';
import { EndSessionController } from './http/end-session.controller.js';
import { RevokeController } from './http/revoke.controller.js';
import { TokenController } from './http/token.controller.js';
import { UserinfoController } from './http/userinfo.controller.js';
import { DbKeyStore } from './keys/db-key-store.js';
import { openOrCreateSecret } from './keys/sealed-secrets.js';
import { AuthorizationFlow } from './login/authorization-flow.js';
import { LoginQueue } from './login/login-queue.interceptor.js';
import { LoginController } from './login/login.controller.js';
import { SetupController } from './setup/setup.controller.js';
import { SetupService } from './setup/setup.service.js';
import { AdminGuard } from './sso/admin.guard.js';
import { SsoService } from './sso/sso.service.js';
import { CodeStore } from './tokens/code-store.js';
import { AccessTokens } from './tokens/known-audience.js';
import { PgRefreshTokenStore } from './tokens/pg-refresh-token.store.js';
import { PgTokenRevocationStore } from './tokens/pg-token-revocation.store.js';
import {
  ISSUER_OPTIONS,
  type IssuerOptions,
  issuerOptions,
  TokenIssuer,
} from './tokens/token-issuer.js';
import { MIN_PASSWORD_LENGTH } from './users/passwords.js';
import { UsersRepository } from './users/users.repository.js';

const PING = limited('SELECT 1', 2000);

/** The first address anybody opens: /login sends each visitor to the right place. */
@Public()
@Controller()
class RootController {
  @Get()
  @Redirect('/login', 303)
  root(): void {}
}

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
// numbers. No rate-limit headers: they would tell which limit was hit. A home connection commonly
// gets an IPv6 /56, so that is one address: by the default /64 it would have 256 budgets.
const throttlerModule = (): DynamicModule =>
  ThrottlerModule.forRoot({
    setHeaders: false,
    ipv6SubnetPrefix: 56,
    throttlers: [{ ttl: 60_000, limit: 5 }],
  });

// Global guards run in the order listed: a forged post is refused before the session is read.
// Rate limits are route guards, which Nest runs later. Nearly all the routes with one are public, and
// AdminGuard lets those through without touching the database. One's own activity and the exports
// are not: there it reads the session also past the limit, and who has none spends nothing of it.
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
      policy: { minLength: MIN_PASSWORD_LENGTH },
      breachCheck: config.hibp ? {} : false,
    }),
  });

/** The token stores and the library's options, once for its module and for `TokenIssuer`. */
@Global()
@Module({})
class TokensModule {
  static forRoot(config: ServerConfig): DynamicModule {
    return {
      module: TokensModule,
      providers: [
        PgRefreshTokenStore,
        PgTokenRevocationStore,
        {
          provide: ISSUER_OPTIONS,
          inject: [DbKeyStore, PgRefreshTokenStore, PgTokenRevocationStore],
          useFactory: (
            keys: DbKeyStore,
            refreshTokens: PgRefreshTokenStore,
            revocations: PgTokenRevocationStore,
          ) => issuerOptions(config, keys, refreshTokens, revocations),
        },
      ],
      exports: [PgRefreshTokenStore, PgTokenRevocationStore, ISSUER_OPTIONS],
    };
  }
}

const authenticationModule = (): DynamicModule =>
  AuthenticationModule.registerAsync({
    inject: [ISSUER_OPTIONS],
    useFactory: (options: IssuerOptions) => options,
  });

@Module({})
export class AppModule {
  static forRoot(config: ServerConfig, pool: Pool): DynamicModule {
    return {
      module: AppModule,
      imports: [
        DbModule.forRoot(pool), // the first, so that its pool ends last: see `AuditLog`
        AuditModule,
        envelopeModule(config),
        KeysModule.forRoot(config.ttl),
        passwordModule(config),
        TokensModule.forRoot(config),
        authenticationModule(),
        throttlerModule(),
      ],
      controllers: [
        RootController,
        HealthController,
        SetupController,
        AuthorizeController,
        LoginController,
        TokenController,
        UserinfoController,
        RevokeController,
        EndSessionController,
        DiscoveryController,
        HomeController,
        AppsController,
        UsersController,
        KeysController,
        AuditController,
        ActivityController,
      ],
      providers: [
        { provide: SERVER_CONFIG, useValue: config },
        ...guards(config),
        UsersRepository,
        SetupService,
        SsoService,
        AppsRepository,
        AppsService,
        AuditReader,
        AuditExport,
        CodeStore,
        AuthorizationFlow,
        LoginQueue,
        TokenIssuer,
        AccessTokens,
        Pruner,
      ],
    };
  }
}
