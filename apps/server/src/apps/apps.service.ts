import { timingSafeEqual } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { inTransaction, PG_POOL } from '../db/pool.js';
import { PageException } from '../http/error-pages.filter.js';
import type { ClientAuth } from '../oauth/client-auth.js';
import { OAuthError } from '../oauth/errors.js';
import { newOpaque, sha256Hex } from '../opaque.js';
import type { AppInput } from './app-input.js';
import {
  APP_COLUMNS,
  type AppRecord,
  AppsRepository,
  isClientId,
  newClientId,
} from './apps.repository.js';

const notFound = (): PageException =>
  new PageException(404, { title: 'App not found', text: 'It may have been deleted.' });

/** The origins whose pages may call the token endpoint: those of a browser app. */
function corsOriginsOf({ type, redirectUris }: AppInput): string[] {
  if (type !== 'public') return [];
  const origins = redirectUris
    .map(uri => new URL(uri))
    .filter(({ protocol }) => protocol === 'https:' || protocol === 'http:')
    .map(({ origin }) => origin);
  return [...new Set(origins)];
}

/** The values of the columns that a form sets, in the order that `create` and `update` name them. */
const editable = (input: AppInput): unknown[] => [
  input.name,
  input.redirectUris,
  input.postLogoutRedirectUris,
  corsOriginsOf(input),
  input.audience,
  input.extraScopes,
  input.refreshEnabled,
];

/** `method` decides, and not whether there is a secret: an empty one is still an attempt. */
function provesIdentity({ secretHash }: AppRecord, { method, secret }: ClientAuth): boolean {
  if (secretHash === null) return method === 'none'; // a public app
  if (method === 'none' || !secret) return false;
  return timingSafeEqual(Buffer.from(sha256Hex(secret)), Buffer.from(secretHash));
}

/**
 * Codes that nobody redeemed yet were made for the app as it was before. Used ones stay: they are
 * how a replay is detected. Always the app first, then its codes, like the authorization flow.
 *
 * ponytail: any edit does it, also a new name. It costs a login to whoever is within the 60 seconds
 * of a code; compare the old and the new app if that ever matters.
 */
async function dropUnusedCodes(client: PoolClient, clientId: string): Promise<void> {
  await client.query('DELETE FROM authorization_codes WHERE client_id = $1 AND used_at IS NULL', [
    clientId,
  ]);
}

/** Runs one write about the app. Throws the 404 page when there is no such app. */
async function write(
  db: Pool | PoolClient,
  id: string,
  sql: string,
  values: readonly unknown[] = [],
): Promise<AppRecord> {
  if (!isClientId(id)) throw notFound();
  const { rows } = await db.query<AppRecord>(`${sql} RETURNING ${APP_COLUMNS}`, [id, ...values]);
  if (rows[0] === undefined) throw notFound();
  return rows[0];
}

/** Every write to the registered apps goes through here. */
@Injectable()
export class AppsService {
  constructor(
    @Inject(PG_POOL) private readonly pool: Pool,
    private readonly apps: AppsRepository,
  ) {}

  /** Whoever creates the app sees the secret once: only its hash is stored. */
  async create(input: AppInput): Promise<{ app: AppRecord; secret?: string }> {
    const secret = input.type === 'public' ? undefined : newOpaque();
    const app = await write(
      this.pool,
      newClientId(),
      `INSERT INTO apps (client_id, name, redirect_uris, post_logout_redirect_uris, cors_origins,
         audience, extra_scopes, refresh_enabled, type, secret_hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [...editable(input), input.type, secret === undefined ? null : sha256Hex(secret)],
    );
    return secret === undefined ? { app } : { app, secret };
  }

  async update(id: string, input: AppInput): Promise<AppRecord> {
    // ponytail: the last write wins, so two admins editing one app at once overwrite each other. The
    // upgrade: the form carries a digest of the stored settings, compared inside the transaction.
    // Not locked: the type of an app never changes.
    if ((await this.existing(id)).type !== input.type) {
      throw new PageException(400, {
        title: 'The type cannot change',
        text: 'Create another app for the new type.',
      });
    }
    return inTransaction(this.pool, async client => {
      const app = await write(
        client,
        id,
        `UPDATE apps SET name = $2, redirect_uris = $3, post_logout_redirect_uris = $4,
           cors_origins = $5, audience = $6, extra_scopes = $7, refresh_enabled = $8
         WHERE client_id = $1`,
        editable(input),
      );
      await dropUnusedCodes(client, id);
      return app;
    });
  }

  /** The previous secret stops working at once. */
  async regenerateSecret(id: string): Promise<string> {
    if ((await this.existing(id)).type === 'public') {
      throw new PageException(400, {
        title: 'This app has no secret',
        text: 'A public app cannot keep one.',
      });
    }
    const secret = newOpaque();
    await write(this.pool, id, 'UPDATE apps SET secret_hash = $2 WHERE client_id = $1', [
      sha256Hex(secret),
    ]);
    return secret;
  }

  setDisabled(id: string, disabled: boolean): Promise<void> {
    return inTransaction(this.pool, async client => {
      await write(client, id, 'UPDATE apps SET disabled = $2 WHERE client_id = $1', [disabled]);
      if (disabled) await dropUnusedCodes(client, id);
    });
  }

  /** Its codes go with it. */
  async delete(id: string): Promise<void> {
    await write(this.pool, id, 'DELETE FROM apps WHERE client_id = $1');
  }

  /** The enabled app that the credentials belong to. Every failure is the same error. */
  async authenticate(auth: ClientAuth): Promise<AppRecord> {
    const app = await this.apps.findByClientId(auth.clientId);
    if (app === undefined || app.disabled || !provesIdentity(app, auth)) {
      throw new OAuthError('invalid_client', 'The client authentication failed.');
    }
    return app;
  }

  /** The app, or the 404 page. Disabled ones too. */
  async existing(id: string): Promise<AppRecord> {
    const app = await this.apps.findByClientId(id);
    if (app === undefined) throw notFound();
    return app;
  }
}
