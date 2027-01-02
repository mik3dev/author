import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { inTransaction, PG_POOL } from '../db/pool.js';

// Adapted from the library example's `src/storage/pg/pg-users.repository.ts`.

export interface User {
  id: string;
  email: string;
  name: string;
  passwordHash: string;
  isAdmin: boolean;
  isAuditor: boolean;
  disabled: boolean;
  mustChangePassword: boolean;
  /** Until when a temporary password is good. Null: no limit, or not a temporary one. */
  temporaryUntil: number | null;
  createdAt: Date;
}

type NewUser = Pick<User, 'email' | 'name' | 'passwordHash' | 'isAdmin' | 'mustChangePassword'>;

/** What else a change of a user does, in its transaction and after the `users` row is written. */
export type WithChange = (client: PoolClient) => Promise<void>;
/** The same for a flag. `unchanged`: it had that value already. */
export type WithFlag = (client: PoolClient, unchanged: boolean) => Promise<void>;
/** The same for a new user. */
export type WithNewUser = (client: PoolClient, user: User) => Promise<void>;

const COLUMNS = `id, email, name, password_hash AS "passwordHash", is_admin AS "isAdmin",
  is_auditor AS "isAuditor", disabled, must_change_password AS "mustChangePassword",
  temporary_until AS "temporaryUntil", created_at AS "createdAt"`;
// It travels by chat or email, and stays there.
const TEMPORARY_PASSWORD_MS = 7 * 24 * 3_600_000;
// The name that Postgres gave to the UNIQUE of the column.
const EMAIL_IS_UNIQUE = 'users_email_key';
// The id column is a uuid: anything else would be a query error instead of "no such user".
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const EMAIL = /^[^@\s\p{Cc}]+@[^@\s\p{Cc}]+$/u;
const EMAIL_MAX = 254;

export const temporaryPasswordExpired = ({ mustChangePassword, temporaryUntil }: User): boolean =>
  mustChangePassword && temporaryUntil !== null && temporaryUntil <= Date.now();

export const normalizeEmail = (email: string): string =>
  email.trim().toLowerCase().normalize('NFC');

/** The normalized address, or undefined when the value is not one. */
export function parseEmail(value: string | undefined): string | undefined {
  const email = normalizeEmail(value ?? '');
  return email.length <= EMAIL_MAX && EMAIL.test(email) ? email : undefined;
}

async function insert(client: PoolClient, user: NewUser): Promise<User> {
  const { rows } = await client.query<User>(
    `INSERT INTO users
       (id, email, name, password_hash, is_admin, must_change_password, temporary_until)
     VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING ${COLUMNS}`,
    [
      randomUUID(),
      normalizeEmail(user.email),
      user.name,
      user.passwordHash,
      user.isAdmin,
      user.mustChangePassword,
      user.mustChangePassword ? Date.now() + TEMPORARY_PASSWORD_MS : null,
    ],
  );
  return rows[0] as User;
}

/** What `write` gives, or 'duplicate' when another user has the email. Only then: it may write more. */
async function unlessTaken<T>(write: Promise<T>): Promise<T | 'duplicate'> {
  try {
    return await write;
  } catch (error) {
    if ((error as { constraint?: unknown }).constraint === EMAIL_IS_UNIQUE) return 'duplicate';
    throw error;
  }
}

async function adminExists(db: Pool | PoolClient): Promise<boolean> {
  const { rows } = await db.query<{ found: boolean }>(
    'SELECT EXISTS (SELECT FROM users WHERE is_admin) AS found',
  );
  return rows[0]?.found === true;
}

/** Whether nobody else could sign in and administrate: an expired temporary password does not count. */
async function isLastActiveAdmin(client: PoolClient, id: string): Promise<boolean> {
  const { rows } = await client.query<{ id: string }>(
    `SELECT id FROM users
      WHERE is_admin AND NOT disabled
        AND (id = $1 OR NOT must_change_password OR coalesce(temporary_until > $2, true)) LIMIT 2`,
    [id, Date.now()],
  );
  return rows.length === 1 && rows[0]?.id === id.toLowerCase();
}

@Injectable()
export class UsersRepository {
  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  create(input: NewUser, also?: WithNewUser): Promise<User | 'duplicate'> {
    return unlessTaken(
      inTransaction(this.pool, async client => {
        const user = await insert(client, input);
        await also?.(client, user);
        return user;
      }),
    );
  }

  async findByEmail(value: string | undefined): Promise<User | undefined> {
    const email = parseEmail(value);
    if (email === undefined) return undefined; // Postgres would refuse some of these (NUL)
    const { rows } = await this.pool.query<User>(`SELECT ${COLUMNS} FROM users WHERE email = $1`, [
      email,
    ]);
    return rows[0];
  }

  async findById(id: string): Promise<User | undefined> {
    if (!UUID.test(id)) return undefined;
    const { rows } = await this.pool.query<User>(`SELECT ${COLUMNS} FROM users WHERE id = $1`, [
      id,
    ]);
    return rows[0];
  }

  async list(): Promise<User[]> {
    const { rows } = await this.pool.query<User>(
      `SELECT ${COLUMNS} FROM users ORDER BY created_at, id`,
    );
    return rows;
  }

  /**
   * Stores a temporary password in place of the one of `previousHash`, and runs `also` with it.
   * Returns the user as they are then. Undefined, with nothing done, when that password is not the
   * current one any more: so of two resets at once, only the one that stays is shown.
   */
  async resetPassword(
    id: string,
    previousHash: string,
    hash: string,
    also?: WithChange,
  ): Promise<User | undefined> {
    if (!UUID.test(id)) return undefined;
    return inTransaction(this.pool, async client => {
      const { rows } = await client.query<User>(
        `UPDATE users SET password_hash = $3, must_change_password = true, temporary_until = $4
          WHERE id = $1 AND password_hash = $2 RETURNING ${COLUMNS}`,
        [id, previousHash, hash, Date.now() + TEMPORARY_PASSWORD_MS],
      );
      if (rows.length > 0) await also?.(client);
      return rows[0];
    });
  }

  /** Stores the upgraded hash of the same password; false when `verified` was replaced meanwhile. */
  async upgradeHash(id: string, verified: string, hash: string): Promise<boolean> {
    const { rowCount } = await this.pool.query(
      'UPDATE users SET password_hash = $3 WHERE id = $1 AND password_hash = $2',
      [id, verified, hash],
    );
    return rowCount === 1;
  }

  /**
   * Replaces a temporary password by the user's own. `credentialHash` is the one that the restricted
   * session was opened with: false, with nothing done, when that password is not the current one any
   * more. Otherwise `also` runs with it.
   */
  async replaceTemporaryPassword(
    id: string,
    credentialHash: string,
    hash: string,
    also?: WithChange,
  ): Promise<boolean> {
    return inTransaction(this.pool, async client => {
      const { rowCount } = await client.query(
        `UPDATE users SET password_hash = $3, must_change_password = false, temporary_until = NULL
         WHERE id = $1 AND must_change_password
           AND encode(sha256(convert_to(password_hash, 'UTF8')), 'hex') = $2`,
        [id, credentialHash, hash],
      );
      if (rowCount !== 1) return false;
      await also?.(client);
      return true;
    });
  }

  setDisabled(id: string, disabled: boolean, also?: WithFlag): Promise<'ok' | 'last-admin'> {
    return this.setFlag(id, 'disabled', disabled, disabled, also);
  }

  setAdmin(id: string, isAdmin: boolean, also?: WithFlag): Promise<'ok' | 'last-admin'> {
    return this.setFlag(id, 'is_admin', isAdmin, !isAdmin, also);
  }

  /** Never refused: an auditor does not count as an administrator. */
  async setAuditor(id: string, isAuditor: boolean, also?: WithFlag): Promise<void> {
    await this.setFlag(id, 'is_auditor', isAuditor, false, also);
  }

  hasAdmin(): Promise<boolean> {
    return adminExists(this.pool);
  }

  createFirstAdmin(
    input: Pick<NewUser, 'email' | 'name' | 'passwordHash'>,
    also?: WithNewUser,
  ): Promise<User | 'exists' | 'duplicate'> {
    return unlessTaken(
      this.serialized(async client => {
        if (await adminExists(client)) return 'exists';
        const user = await insert(client, { ...input, isAdmin: true, mustChangePassword: false });
        await also?.(client, user);
        return user;
      }),
    );
  }

  /** `removes`: the new value takes an active admin away. */
  private async setFlag(
    id: string,
    column: 'disabled' | 'is_admin' | 'is_auditor',
    value: boolean,
    removes: boolean,
    also?: WithFlag,
  ): Promise<'ok' | 'last-admin'> {
    if (!UUID.test(id)) return 'ok';
    return this.serialized(async client => {
      if (removes && (await isLastActiveAdmin(client, id))) return 'last-admin';
      const { rows } = await client.query<{ differs: boolean }>(
        `SELECT ${column} <> $2 AS differs FROM users WHERE id = $1 FOR NO KEY UPDATE`,
        [id, value],
      );
      await client.query(`UPDATE users SET ${column} = $2 WHERE id = $1`, [id, value]);
      await also?.(client, rows[0]?.differs !== true);
      return 'ok';
    });
  }

  /**
   * One at a time across servers: "is there another admin?" and the write that depends on the
   * answer must not interleave.
   */
  private serialized<T>(run: (client: PoolClient) => Promise<T>): Promise<T> {
    return inTransaction(this.pool, async client => {
      await client.query(`SELECT pg_advisory_xact_lock('users'::regclass::oid::bigint)`);
      return run(client);
    });
  }
}
