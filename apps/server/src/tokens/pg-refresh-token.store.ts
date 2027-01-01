import type {
  ConsumeResult,
  RefreshTokenRecord,
  RefreshTokenStore,
  SessionData,
} from '@mik3dev/nestjs-auth';
import { Inject, Injectable } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { AuditLog } from '../audit/audit-log.js';
import { changeMany, inTransaction, PG_POOL } from '../db/pool.js';

type LiveRow = {
  family_id: string;
  expires_at: number;
  family_expires_at: number | null;
  session: SessionData;
};
type UsedRow = { family_id: string; subject: string; client_id: string | null };
type Reused = Extract<ConsumeResult, { status: 'reused' }>;

const NOT_REVOKED = 'NOT EXISTS (SELECT 1 FROM revoked_families r WHERE r.family_id = t.family_id)';

const okOf = (tokenHash: string, row: LiveRow): ConsumeResult => ({
  status: 'ok',
  record: {
    tokenHash,
    familyId: row.family_id,
    expiresAt: row.expires_at,
    ...(row.family_expires_at !== null && { familyExpiresAt: row.family_expires_at }),
    session: row.session,
  },
});

/**
 * Refresh tokens in Postgres, adapted from the library example's store of the same name. Rotation is
 * atomic per hash: the single UPDATE in `consume` flips `consumed_at` for exactly one of any number
 * of concurrent callers (row lock + re-check).
 */
@Injectable()
export class PgRefreshTokenStore implements RefreshTokenStore {
  constructor(
    @Inject(PG_POOL) private readonly pool: Pool,
    private readonly audit: AuditLog,
  ) {}

  async save(record: RefreshTokenRecord): Promise<void> {
    // Postgres sorts NaN above every number: such a token would never expire.
    if (!Number.isFinite(record.expiresAt)) throw new Error('expiresAt must be a finite number');
    const { session } = record;
    // Re-saving an existing hash must not reset its consumed state. A revoked family stores the row
    // too: it consumes as invalid (see consume).
    await this.pool.query(
      `INSERT INTO refresh_tokens
         (token_hash, family_id, subject, expires_at, family_expires_at, session, client_id, sid)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (token_hash) DO NOTHING`,
      [
        record.tokenHash,
        record.familyId,
        session.subject,
        record.expiresAt,
        record.familyExpiresAt ?? null,
        JSON.stringify(session),
        session.clientId ?? null,
        session.loginId ?? null,
      ],
    );
  }

  /** What `consume` would answer. Changes and logs nothing. */
  async find(tokenHash: string, now: number): Promise<ConsumeResult> {
    if (!Number.isFinite(now)) return { status: 'invalid' };
    const { rows } = await this.pool.query<LiveRow>(
      `SELECT family_id, expires_at, family_expires_at, session FROM refresh_tokens t
        WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > $2 AND ${NOT_REVOKED}`,
      [tokenHash, now],
    );
    if (rows[0] !== undefined) return okOf(tokenHash, rows[0]);
    return (await this.reuseOf(tokenHash)) ?? { status: 'invalid' };
  }

  async consume(tokenHash: string, now: number): Promise<ConsumeResult> {
    // A non-finite clock passes no expiry comparison: grant nothing and burn nothing.
    if (!Number.isFinite(now)) return { status: 'invalid' };
    // `o` is the pre-update row: RETURNING gives the session while the stored one is cleared (slim marker).
    const consumed = await this.pool.query<LiveRow>(
      `UPDATE refresh_tokens t SET consumed_at = $2, session = NULL
         FROM refresh_tokens o
        WHERE t.token_hash = $1 AND o.token_hash = t.token_hash
          AND t.consumed_at IS NULL AND t.expires_at > $2 AND ${NOT_REVOKED}
        RETURNING t.family_id, t.expires_at, t.family_expires_at, o.session`,
      [tokenHash, now],
    );
    if (consumed.rows[0] !== undefined) return okOf(tokenHash, consumed.rows[0]);
    const reused = await this.reuseOf(tokenHash);
    if (reused === undefined) return { status: 'invalid' };
    // Here, because the `refresh.reused` event of the library does not name the client.
    this.audit.warn({
      action: 'refresh.reused',
      reason: 'reused',
      userId: reused.subject,
      clientId: reused.clientId,
    });
    return reused;
  }

  async revokeFamily(familyId: string): Promise<void> {
    await this.pool.query(
      `INSERT INTO revoked_families (family_id, revoked_at) VALUES ($1, $2)
       ON CONFLICT DO NOTHING`,
      [familyId, Date.now()],
    );
  }

  // The three below revoke only families that exist now: a later login makes a new family id.
  // Revoking by login or by app is up to us: the library keeps both in the session, but has no method
  // for it. `client` is that of the transaction that the revocation belongs to.

  revokeSubject(subject: string, client?: PoolClient): Promise<void> {
    return this.revokeWhere('subject', subject, client);
  }

  /** Of one session, or of several that end together. */
  revokeBySid(sid: string | string[], client?: PoolClient): Promise<void> {
    return this.revokeWhere('sid', sid, client);
  }

  revokeByClient(clientId: string, client?: PoolClient): Promise<void> {
    return this.revokeWhere('client_id', clientId, client);
  }

  private async revokeWhere(
    column: 'subject' | 'sid' | 'client_id',
    value: string | string[],
    client?: PoolClient,
  ): Promise<void> {
    if (client === undefined) {
      return inTransaction(this.pool, own => this.revokeWhere(column, value, own));
    }
    // In order, so that two of these with families in common cannot deadlock.
    await changeMany(
      client,
      `INSERT INTO revoked_families (family_id, revoked_at)
       SELECT DISTINCT family_id, $2::double precision FROM refresh_tokens
        WHERE ${column} = ANY($1) ORDER BY family_id
       ON CONFLICT DO NOTHING`,
      [[value].flat(), Date.now()],
    );
  }

  /**
   * A token that was used comes back: a replay, also when it has expired by now, because the thief
   * may have the tokens that came after it. `prune` keeps it as long as any token of its family.
   */
  private async reuseOf(tokenHash: string): Promise<Reused | undefined> {
    const { rows } = await this.pool.query<UsedRow>(
      `SELECT family_id, subject, client_id FROM refresh_tokens t
        WHERE token_hash = $1 AND consumed_at IS NOT NULL AND ${NOT_REVOKED}`,
      [tokenHash],
    );
    const [row] = rows;
    if (row === undefined) return undefined;
    return {
      status: 'reused',
      familyId: row.family_id,
      subject: row.subject,
      clientId: row.client_id ?? undefined,
    };
  }
}
