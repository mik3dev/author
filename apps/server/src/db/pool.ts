import {
  type DynamicModule,
  Global,
  Inject,
  Logger,
  Module,
  type OnApplicationShutdown,
} from '@nestjs/common';
import { Pool } from 'pg';

/** Injection token of the app's Postgres pool. */
export const PG_POOL = Symbol('PG_POOL');

// Without a limit, a server that accepts the socket and says nothing hangs boot and requests.
const CONNECT_TIMEOUT_MS = 5000;

const logger = new Logger('Postgres');

export function createPool(url: string): Pool {
  const pool = new Pool({ connectionString: url, connectionTimeoutMillis: CONNECT_TIMEOUT_MS });
  // An idle client error must not crash the process; constant message, no details.
  pool.on('error', () => logger.warn('Postgres idle client error'));
  return pool;
}

/** Makes the pool injectable everywhere and ends it once the app has stopped serving. */
@Global()
@Module({})
export class DbModule implements OnApplicationShutdown {
  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  static forRoot(pool: Pool): DynamicModule {
    return {
      module: DbModule,
      providers: [{ provide: PG_POOL, useValue: pool }],
      exports: [PG_POOL],
    };
  }

  async onApplicationShutdown(): Promise<void> {
    await this.pool.end();
  }
}
