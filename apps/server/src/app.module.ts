import {
  Controller,
  type DynamicModule,
  Get,
  Inject,
  Logger,
  Module,
  ServiceUnavailableException,
} from '@nestjs/common';
import type { Pool, QueryConfig } from 'pg';
import { DbModule, PG_POOL } from './db/pool.js';

// `query_timeout` is read per query by pg, but @types/pg only declares it on the client.
const PING: QueryConfig & { query_timeout: number } = { text: 'SELECT 1', query_timeout: 2000 };

@Controller()
class HealthController {
  private readonly logger = new Logger('Health');

  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  @Get('healthz')
  async health(): Promise<{ ok: true }> {
    try {
      await this.pool.query(PING);
    } catch (error) {
      // The code only: the message may name the host or the user.
      const code = (error as { code?: unknown }).code;
      this.logger.warn(`Postgres did not answer${typeof code === 'string' ? ` (${code})` : ''}`);
      throw new ServiceUnavailableException({ ok: false });
    }
    return { ok: true };
  }
}

@Module({})
export class AppModule {
  static forRoot(pool: Pool): DynamicModule {
    return {
      module: AppModule,
      imports: [DbModule.forRoot(pool)],
      controllers: [HealthController],
    };
  }
}
