import type { TokenRevocationStore } from '@mik3dev/nestjs-auth';
import { Inject, Injectable } from '@nestjs/common';
import type { Pool } from 'pg';
import { PG_POOL } from '../db/pool.js';

/** Revoked access tokens in Postgres. Copied from the library example's store of the same name. */
@Injectable()
export class PgTokenRevocationStore implements TokenRevocationStore {
  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  async revoke(jti: string, expiresAt: number): Promise<void> {
    if (!Number.isFinite(expiresAt)) throw new Error('expiresAt must be a finite number');
    await this.pool.query(
      `INSERT INTO revoked_jtis (jti, expires_at) VALUES ($1, $2)
       ON CONFLICT (jti) DO UPDATE SET expires_at = GREATEST(revoked_jtis.expires_at, EXCLUDED.expires_at)`,
      [jti, expiresAt],
    );
  }

  async isRevoked(jti: string, now: number): Promise<boolean> {
    // A non-finite clock cannot prove expiry: a revoked jti stays revoked (fail closed).
    const { rowCount } = Number.isFinite(now)
      ? await this.pool.query('SELECT 1 FROM revoked_jtis WHERE jti = $1 AND expires_at > $2', [
          jti,
          now,
        ])
      : await this.pool.query('SELECT 1 FROM revoked_jtis WHERE jti = $1', [jti]);
    return rowCount === 1;
  }
}
