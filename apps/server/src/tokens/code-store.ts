import { Inject, Injectable } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { PG_POOL } from '../db/pool.js';
import { newOpaque, sha256Hex } from '../opaque.js';

/** What a code stands for. */
export interface CodeGrant {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  nonce?: string;
  scope: string[];
  audience: string | null;
  userId: string;
  sid: string;
  authTimeMs: number;
  amr: string[];
}

/** What a code produced. */
export interface LinkedTokens {
  familyId?: string;
  jti: string;
  accessExpiresAt: number;
}

type GrantRow = Omit<CodeGrant, 'nonce'> & { nonce: string | null };
type LinkedRow = { [K in keyof LinkedTokens]-?: LinkedTokens[K] | null };

const GRANT = `client_id AS "clientId", redirect_uri AS "redirectUri",
  code_challenge AS "codeChallenge", nonce, scope, audience, user_id AS "userId", sid,
  auth_time_ms AS "authTimeMs", amr`;
const LINKED = `family_id AS "familyId", access_jti AS jti, access_expires_at AS "accessExpiresAt"`;

/** Authorization codes: good once, for 60 seconds, and stored as their hash. */
@Injectable()
export class CodeStore {
  constructor(
    @Inject(PG_POOL) private readonly pool: Pool,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'ttl'>,
  ) {}

  /** `db`: the client of a transaction that the code belongs to. */
  async create(grant: CodeGrant, db: Pool | PoolClient = this.pool): Promise<string> {
    const code = newOpaque();
    await db.query(
      `INSERT INTO authorization_codes
         (code_hash, client_id, redirect_uri, code_challenge, nonce, scope, audience, user_id, sid,
          auth_time_ms, amr, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [
        sha256Hex(code),
        grant.clientId,
        grant.redirectUri,
        grant.codeChallenge,
        grant.nonce,
        grant.scope,
        grant.audience,
        grant.userId,
        grant.sid,
        grant.authTimeMs,
        grant.amr,
        Date.now() + this.config.ttl.codeSec * 1000,
      ],
    );
    return code;
  }

  /** Also a used or expired code: a replay is validated like any other request before `consume`. */
  async find(code: string): Promise<CodeGrant | undefined> {
    const { rows } = await this.pool.query<GrantRow>(
      `SELECT ${GRANT} FROM authorization_codes WHERE code_hash = $1`,
      [sha256Hex(code)],
    );
    if (rows[0] === undefined) return undefined;
    const { nonce, ...grant } = rows[0];
    return nonce === null ? grant : { ...grant, nonce };
  }

  /**
   * Uses the code: 'ok' for one caller only. A code that was used before is a replay, however old it
   * is, and comes with the tokens it produced so far.
   */
  async consume(code: string): Promise<'ok' | 'expired' | { replayed: Partial<LinkedTokens> }> {
    const values = [sha256Hex(code), Date.now()];
    const used = await this.pool.query(
      `UPDATE authorization_codes SET used_at = $2
        WHERE code_hash = $1 AND used_at IS NULL AND expires_at > $2`,
      values,
    );
    if (used.rowCount === 1) return 'ok';
    // The mark tells `linkTokens` about a replay that came before the tokens were linked.
    const { rows } = await this.pool.query<LinkedRow>(
      `UPDATE authorization_codes SET replayed_at = $2
        WHERE code_hash = $1 AND used_at IS NOT NULL RETURNING ${LINKED}`,
      values,
    );
    return rows[0] === undefined ? 'expired' : { replayed: withoutNulls(rows[0]) };
  }

  /**
   * Remembers what the code produced. Unless 'ok', nobody else will know these tokens, so the caller
   * must revoke them. 'replayed': somebody used the code again in the meantime. 'gone': the code was
   * deleted, with its app.
   */
  async linkTokens(
    code: string,
    { familyId, jti, accessExpiresAt }: LinkedTokens,
  ): Promise<'ok' | 'replayed' | 'gone'> {
    const { rows } = await this.pool.query<{ replayed: boolean }>(
      `UPDATE authorization_codes SET family_id = $2, access_jti = $3, access_expires_at = $4
        WHERE code_hash = $1 RETURNING replayed_at IS NOT NULL AS replayed`,
      [sha256Hex(code), familyId, jti, accessExpiresAt],
    );
    if (rows[0] === undefined) return 'gone';
    return rows[0].replayed ? 'replayed' : 'ok';
  }
}

const withoutNulls = (row: LinkedRow): Partial<LinkedTokens> =>
  Object.fromEntries(Object.entries(row).filter(([, value]) => value !== null));
