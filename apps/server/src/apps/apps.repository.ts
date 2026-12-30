import { randomUUID } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { PG_POOL } from '../db/pool.js';
import type { OAuthClient } from '../oauth/client.js';
import { isAudience } from './app-input.js';

export interface AppRecord extends OAuthClient {
  name: string;
  /** SHA-256 of the secret; null for a public app. */
  secretHash: string | null;
  disabled: boolean;
  createdAt: Date;
}

export const APP_COLUMNS = `client_id AS "clientId", name, type, secret_hash AS "secretHash",
  redirect_uris AS "redirectUris", post_logout_redirect_uris AS "postLogoutRedirectUris",
  audience, extra_scopes AS "extraScopes", refresh_enabled AS "refreshEnabled", disabled,
  created_at AS "createdAt"`;

const CLIENT_ID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

export const newClientId = (): string => randomUUID();

/** Whether we could have generated it. Postgres would refuse some of the others (NUL). */
export const isClientId = (value: string): boolean => CLIENT_ID.test(value);

const isOrigin = (value: string): boolean => URL.canParse(value) && new URL(value).origin === value;

@Injectable()
export class AppsRepository {
  constructor(@Inject(PG_POOL) private readonly pool: Pool) {}

  /** Disabled apps too: what they may do is the caller's decision. */
  findByClientId(id: string): Promise<AppRecord | undefined> {
    return this.select(this.pool, id, '');
  }

  /**
   * An app that may send browsers here. A disabled or service app counts as unknown, so that a page
   * does not tell them apart.
   */
  async findForSignIn(id: string): Promise<AppRecord | undefined> {
    const app = await this.findByClientId(id);
    return app?.disabled || app?.type === 'service' ? undefined : app;
  }

  /** The app as it is now. It cannot change until the transaction of `client` ends. */
  hold(client: PoolClient, id: string): Promise<AppRecord | undefined> {
    return this.select(client, id, 'FOR SHARE');
  }

  /** The app, for the transaction of `client` to change. */
  lock(client: PoolClient, id: string): Promise<AppRecord | undefined> {
    return this.select(client, id, 'FOR NO KEY UPDATE');
  }

  async list(): Promise<AppRecord[]> {
    const { rows } = await this.pool.query<AppRecord>(
      `SELECT ${APP_COLUMNS} FROM apps ORDER BY created_at, client_id`,
    );
    return rows;
  }

  /** Whether it is the audience of an enabled app. */
  async isKnownAudience(aud: string): Promise<boolean> {
    return isAudience(aud) && this.exists('audience = $1', aud);
  }

  /** Whether an enabled public app has a redirect URI at this origin. */
  async isPublicOrigin(origin: string): Promise<boolean> {
    return isOrigin(origin) && this.exists(`type = 'public' AND $1 = ANY(cors_origins)`, origin);
  }

  private async select(
    db: Pool | PoolClient,
    id: string,
    lock: '' | 'FOR SHARE' | 'FOR NO KEY UPDATE',
  ): Promise<AppRecord | undefined> {
    if (!isClientId(id)) return undefined;
    const { rows } = await db.query<AppRecord>(
      `SELECT ${APP_COLUMNS} FROM apps WHERE client_id = $1 ${lock}`,
      [id],
    );
    return rows[0];
  }

  private async exists(condition: string, value: string): Promise<boolean> {
    const { rows } = await this.pool.query<{ found: boolean }>(
      `SELECT EXISTS (SELECT FROM apps WHERE NOT disabled AND ${condition}) AS found`,
      [value],
    );
    return rows[0]?.found === true;
  }
}
