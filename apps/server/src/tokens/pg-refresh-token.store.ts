import type {
  ConsumeResult,
  RefreshTokenRecord,
  RefreshTokenStore,
  SessionData,
} from '@mik3dev/nestjs-auth';
import { Inject, Injectable } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { changeMany, inTransaction, PG_POOL } from '../db/pool.js';
import { logEvent } from '../events.js';
import { sha256Hex } from '../opaque.js';

type ConsumedRow = {
  family_id: string;
  expires_at: number;
  family_expires_at: number | null;
  session: SessionData;
};
type ReusedRow = {
  family_id: string;
  subject: string;
  client_id: string | null;
  live: boolean;
};
type PeekRow = { client_id: string; family_id: string; session: SessionData | null };

const NOT_REVOKED = 'NOT EXISTS (SELECT 1 FROM revoked_families r WHERE r.family_id = t.family_id)';

/** A claim that `TokenIssuer` put in the session. */
const textClaim = ({ claims }: SessionData, name: string): string | null => {
  const value = claims[name];
  return typeof value === 'string' ? value : null;
};

/**
 * Refresh tokens in Postgres, adapted from the library example's store of the same name. Rotation is
 * atomic per hash: the single UPDATE in `consume` flips `consumed_at` for exactly one of any number
 * of concurrent callers (row lock + re-check).
 */
@Injectable()
export class PgRefreshTokenStore implements RefreshTokenStore {
  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  async save(record: RefreshTokenRecord): Promise<void> {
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
        textClaim(session, 'client_id'),
        textClaim(session, 'sid'),
      ],
    );
  }

  async consume(tokenHash: string, now: number): Promise<ConsumeResult> {
    // A non-finite clock passes no expiry comparison: grant nothing and burn nothing.
    if (!Number.isFinite(now)) return { status: 'invalid' };
    // `o` is the pre-update row: RETURNING gives the session while the stored one is cleared (slim marker).
    const consumed = await this.pool.query<ConsumedRow>(
      `UPDATE refresh_tokens t SET consumed_at = $2, session = NULL
         FROM refresh_tokens o
        WHERE t.token_hash = $1 AND o.token_hash = t.token_hash
          AND t.consumed_at IS NULL AND t.expires_at > $2 AND ${NOT_REVOKED}
        RETURNING t.family_id, t.expires_at, t.family_expires_at, o.session`,
      [tokenHash, now],
    );
    const [row] = consumed.rows;
    if (row === undefined) return this.reuseOf(tokenHash, now);
    return {
      status: 'ok',
      record: {
        tokenHash,
        familyId: row.family_id,
        expiresAt: row.expires_at,
        ...(row.family_expires_at !== null && { familyExpiresAt: row.family_expires_at }),
        session: row.session,
      },
    };
  }

  /** Whose token it is, without using it. The scope is gone once the token was consumed. */
  async peek(
    token: string,
  ): Promise<{ clientId: string; familyId: string; scope?: string[] } | undefined> {
    const { rows } = await this.pool.query<PeekRow>(
      `SELECT client_id, family_id, session FROM refresh_tokens
        WHERE token_hash = $1 AND client_id IS NOT NULL`,
      [sha256Hex(token)],
    );
    const [row] = rows;
    if (row === undefined) return undefined;
    const scope = row.session?.scope?.split(' ');
    return {
      clientId: row.client_id,
      familyId: row.family_id,
      ...(scope !== undefined && { scope }),
    };
  }

  async revokeFamily(familyId: string): Promise<void> {
    await this.pool.query(
      `INSERT INTO revoked_families (family_id, revoked_at) VALUES ($1, $2)
       ON CONFLICT DO NOTHING`,
      [familyId, Date.now()],
    );
  }

  // The three below revoke only families that exist now: a later login makes a new family id.
  // GAP(G16): the library revokes one token or everything of a subject, and never inside a
  // transaction of the app. `client` is that of the one that the revocation belongs to.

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
   * may have the tokens that came after it. Anything else is invalid.
   */
  private async reuseOf(tokenHash: string, now: number): Promise<ConsumeResult> {
    const { rows } = await this.pool.query<ReusedRow>(
      `SELECT family_id, subject, client_id, expires_at > $2 AS live FROM refresh_tokens t
        WHERE token_hash = $1 AND consumed_at IS NOT NULL AND ${NOT_REVOKED}`,
      [tokenHash, now],
    );
    const [row] = rows;
    if (row === undefined) return { status: 'invalid' };
    // GAP(G24): the library's contract wants `invalid` for an expired token, used or not, and after
    // that answer the library ends nothing. So the family ends here.
    if (!row.live) await this.revokeFamily(row.family_id);
    // GAP(G12): the library answers a reused token like an unknown one, and tells the app nothing.
    logEvent('refresh.reused', {
      userId: row.subject,
      ...(row.client_id !== null && { clientId: row.client_id }),
    });
    return row.live ? { status: 'reused', familyId: row.family_id } : { status: 'invalid' };
  }
}
