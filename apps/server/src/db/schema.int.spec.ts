import { randomUUID } from 'node:crypto';
import type { Pool } from 'pg';
import { beforeAll, describe, expect, it } from 'vitest';
import { usePgTestDb } from '../../test/test-db.js';

const db = usePgTestDb();

const CHECK_VIOLATION = { code: '23514' };
const UNIQUE_VIOLATION = { code: '23505' };

describe('schema', () => {
  let pool: Pool;
  beforeAll(async () => {
    pool = await db.freshPool();
  });

  const insertApp = (type: string, secretHash: string | null, audience: string | null) =>
    pool.query(
      `INSERT INTO apps (client_id, name, type, secret_hash, audience) VALUES ($1, 'app', $2, $3, $4)
       RETURNING redirect_uris, post_logout_redirect_uris, cors_origins, extra_scopes`,
      [randomUUID(), type, secretHash, audience],
    );

  it('defaults the app lists to empty arrays', async () => {
    const { rows } = await insertApp('public', null, null);
    expect(rows[0]).toEqual({
      redirect_uris: [],
      post_logout_redirect_uris: [],
      cors_origins: [],
      extra_scopes: [],
    });
  });

  it.each([
    ['web without a secret', 'web', null, null],
    ['service without a secret', 'service', null, 'https://api.test'],
    ['public with a secret', 'public', 'hash', null],
    ['service without an audience', 'service', 'hash', null],
    ['an unknown type', 'spa', null, null],
  ])('refuses %s', async (_name, type, secretHash, audience) => {
    await expect(insertApp(type, secretHash, audience)).rejects.toMatchObject(CHECK_VIOLATION);
  });

  it('accepts web and service apps with their required fields', async () => {
    await insertApp('web', 'hash', null);
    await insertApp('service', 'hash', 'https://api.test');
  });

  const insertKey = (line: string, status: string) =>
    pool.query(
      `INSERT INTO signing_keys (kid, line, alg, status, public_jwk, created_at_ms)
       VALUES ($1, $2, 'EdDSA', $3, '{}', 1)`,
      [randomUUID(), line, status],
    );

  it('keeps one active and one next key per line, and any number of retiring ones', async () => {
    for (const line of ['access', 'id']) {
      await insertKey(line, 'active');
      await insertKey(line, 'next');
      await insertKey(line, 'retiring');
      await insertKey(line, 'retiring');
    }
    await expect(insertKey('access', 'active')).rejects.toMatchObject(UNIQUE_VIOLATION);
    await expect(insertKey('id', 'next')).rejects.toMatchObject(UNIQUE_VIOLATION);
    await expect(insertKey('other', 'active')).rejects.toMatchObject(CHECK_VIOLATION);
  });

  it("deletes a user's sessions and codes with the user, and codes with their app", async () => {
    const userId = randomUUID();
    await pool.query(
      `INSERT INTO users (id, email, name, password_hash) VALUES ($1, 'a@example.test', 'A', 'h')`,
      [userId],
    );
    await pool.query(
      `INSERT INTO sso_sessions (sid, cookie_hash, user_id, auth_time_ms, amr, expires_at)
       VALUES ($1, 'c', $2, 1, '{pwd}', 2)`,
      [randomUUID(), userId],
    );
    const addCode = async (hash: string): Promise<string> => {
      const { rows } = await insertApp('public', null, null);
      expect(rows).toHaveLength(1);
      const app = await pool.query<{ client_id: string }>(
        `INSERT INTO apps (client_id, name, type) VALUES ($1, 'c', 'public') RETURNING client_id`,
        [randomUUID()],
      );
      const clientId = app.rows[0]!.client_id;
      await pool.query(
        `INSERT INTO authorization_codes (code_hash, client_id, redirect_uri, code_challenge, scope,
           user_id, sid, auth_time_ms, amr, expires_at)
         VALUES ($1, $2, 'https://app.test/cb', 'x', '{openid}', $3, $4, 1, '{pwd}', 2)`,
        [hash, clientId, userId, randomUUID()],
      );
      return clientId;
    };
    const codes = async () =>
      (await pool.query('SELECT code_hash FROM authorization_codes ORDER BY code_hash')).rows;

    const firstClient = await addCode('one');
    await addCode('two');
    await pool.query('DELETE FROM apps WHERE client_id = $1', [firstClient]);
    expect(await codes()).toEqual([{ code_hash: 'two' }]);

    await pool.query('DELETE FROM users WHERE id = $1', [userId]);
    expect(await codes()).toEqual([]);
    expect((await pool.query('SELECT sid FROM sso_sessions')).rows).toEqual([]);
  });

  it('indexes every foreign key, lookup and pruning column', async () => {
    // A column counts only when some index starts with it.
    const { rows } = await pool.query<{ column: string }>(
      `SELECT c.relname || '.' || a.attname AS column
         FROM pg_class c
         JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
        WHERE c.relnamespace = current_schema()::regnamespace AND c.relkind = 'r'
          AND (a.attname IN ('expires_at', 'family_id', 'user_id', 'client_id', 'sid', 'subject')
               OR EXISTS (SELECT 1 FROM pg_constraint f
                           WHERE f.conrelid = c.oid AND f.contype = 'f' AND a.attnum = ANY (f.conkey)))
          AND NOT EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indkey[0] = a.attnum)`,
    );
    expect(rows.map(row => row.column)).toEqual([]);
  });
});
