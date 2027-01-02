import { timingSafeEqual } from 'node:crypto';
import { ConflictException, Inject, Injectable } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { changesOf } from '../audit/app-changes.js';
import type { Actor } from '../audit/audit-event.js';
import { recordEvent } from '../audit/record.js';
import { changeMany, inTransaction, PG_POOL } from '../db/pool.js';
import { PageException } from '../http/error-pages.filter.js';
import type { ClientAuth } from '../oauth/client-auth.js';
import { OAuthError } from '../oauth/errors.js';
import { newOpaque, sha256Hex } from '../opaque.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import type { AppInput } from './app-input.js';
import {
  APP_COLUMNS,
  type AppRecord,
  AppsRepository,
  isClientId,
  newClientId,
} from './apps.repository.js';

/** The settings of the app are not the ones that the edit was made from any more. */
export class AppChanged extends ConflictException {}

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

/** Stands for what the edit form changes, as it is stored: not for the secret or `disabled`. */
export const settingsDigest = (app: AppRecord): string =>
  sha256Hex(
    JSON.stringify([
      app.name,
      app.redirectUris,
      app.postLogoutRedirectUris,
      app.audience,
      app.extraScopes,
      app.refreshEnabled,
    ]),
  );

/** Whether tokens issued before the edit may stand for something that the app has lost. */
const takesAway = (before: AppRecord, after: AppRecord): boolean =>
  before.extraScopes.some(scope => !after.extraScopes.includes(scope)) ||
  before.audience !== after.audience ||
  (before.refreshEnabled && !after.refreshEnabled);

/** `method` decides, and not whether there is a secret: an empty one is still an attempt. */
function provesIdentity({ secretHash }: AppRecord, { method, secret }: ClientAuth): boolean {
  if (secretHash === null) return method === 'none'; // a public app
  if (method === 'none' || !secret) return false;
  return timingSafeEqual(Buffer.from(sha256Hex(secret)), Buffer.from(secretHash));
}

/**
 * Codes that nobody redeemed yet were made for the app as it was before. Used ones stay: they are
 * how a replay is detected.
 *
 * Known limit: any edit does it, also a new name. It costs a login to whoever is within the 60
 * seconds of a code; compare the old and the new app if that ever matters.
 */
async function dropUnusedCodes(client: PoolClient, clientId: string): Promise<void> {
  await changeMany(
    client,
    'DELETE FROM authorization_codes WHERE client_id = $1 AND used_at IS NULL',
    [clientId],
  );
}

/** Runs one write about the app. Throws the 404 page when there is no such app. */
async function write(
  client: PoolClient,
  id: string,
  sql: string,
  values: readonly unknown[] = [],
): Promise<AppRecord> {
  if (!isClientId(id)) throw notFound();
  const { rows } = await client.query<AppRecord>(`${sql} RETURNING ${APP_COLUMNS}`, [
    id,
    ...values,
  ]);
  if (rows[0] === undefined) throw notFound();
  return rows[0];
}

/**
 * Every write to the registered apps goes through here, and leaves its event in the same transaction:
 * the last statement, after the locks that the change takes.
 */
@Injectable()
export class AppsService {
  constructor(
    @Inject(PG_POOL) private readonly pool: Pool,
    private readonly apps: AppsRepository,
    private readonly refreshTokens: PgRefreshTokenStore,
  ) {}

  /** Whoever creates the app sees the secret once: only its hash is stored. */
  create(input: AppInput, actor: Actor): Promise<{ app: AppRecord; secret?: string }> {
    const secret = input.type === 'public' ? undefined : newOpaque();
    return inTransaction(this.pool, async client => {
      const app = await write(
        client,
        newClientId(),
        `INSERT INTO apps (client_id, name, redirect_uris, post_logout_redirect_uris, cors_origins,
           audience, extra_scopes, refresh_enabled, type, secret_hash)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [...editable(input), input.type, secret === undefined ? null : sha256Hex(secret)],
      );
      await recordEvent(client, {
        ...actor,
        action: 'app.create',
        clientId: app.clientId,
        details: { changes: changesOf(undefined, app) },
      });
      return secret === undefined ? { app } : { app, secret };
    });
  }

  /**
   * `from`: the digest of the settings that the edit was made from. Throws `AppChanged`, with nothing
   * done, when they are not the stored ones: saving would undo a change that the admin never saw.
   */
  update(id: string, input: AppInput, from: string, actor: Actor): Promise<AppRecord> {
    return inTransaction(this.pool, async client => {
      const before = await this.apps.lock(client, id);
      if (before === undefined) throw notFound();
      if (before.type !== input.type) {
        throw new PageException(400, {
          title: 'The type cannot change',
          text: 'Create another app for the new type.',
        });
      }
      if (from !== settingsDigest(before)) throw new AppChanged();
      const app = await write(
        client,
        id,
        `UPDATE apps SET name = $2, redirect_uris = $3, post_logout_redirect_uris = $4,
           cors_origins = $5, audience = $6, extra_scopes = $7, refresh_enabled = $8
         WHERE client_id = $1`,
        editable(input),
      );
      await this.dropIssued(client, id, takesAway(before, app));
      const details = { changes: changesOf(before, app) };
      await recordEvent(client, { ...actor, action: 'app.update', clientId: id, details });
      return app;
    });
  }

  /** The previous secret stops working at once. */
  regenerateSecret(id: string, actor: Actor): Promise<string> {
    return inTransaction(this.pool, async client => {
      const app = await this.apps.lock(client, id);
      if (app === undefined) throw notFound();
      if (app.type === 'public') {
        throw new PageException(400, {
          title: 'This app has no secret',
          text: 'A public app cannot keep one.',
        });
      }
      const secret = newOpaque();
      await write(client, id, 'UPDATE apps SET secret_hash = $2 WHERE client_id = $1', [
        sha256Hex(secret),
      ]);
      await recordEvent(client, { ...actor, action: 'app.secret', clientId: id });
      return secret;
    });
  }

  setDisabled(id: string, disabled: boolean, actor: Actor): Promise<void> {
    return inTransaction(this.pool, async client => {
      const before = await this.apps.lock(client, id);
      if (before === undefined) throw notFound();
      await write(client, id, 'UPDATE apps SET disabled = $2 WHERE client_id = $1', [disabled]);
      if (disabled) await this.dropIssued(client, id, true);
      const action = disabled ? 'app.disable' : 'app.enable';
      const details = before.disabled === disabled ? { unchanged: true } : undefined;
      await recordEvent(client, { ...actor, action, clientId: id, details });
    });
  }

  /** Its codes go with it. */
  delete(id: string, actor: Actor): Promise<void> {
    return inTransaction(this.pool, async client => {
      const app = await write(client, id, 'DELETE FROM apps WHERE client_id = $1');
      await recordEvent(client, {
        ...actor,
        action: 'app.delete',
        clientId: id,
        appName: app.name, // the row is gone
        details: { changes: changesOf(app, undefined) },
      });
    });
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

  /**
   * Takes back what was issued for the app as it was before. Always the app first, then the refresh
   * families, then the codes, like every other transaction: in another order, this and a logout
   * could wait for each other. A refresh that is under way stores its new token in the same family,
   * which is revoked as a whole.
   */
  private async dropIssued(
    client: PoolClient,
    clientId: string,
    withRefreshTokens: boolean,
  ): Promise<void> {
    if (withRefreshTokens) await this.refreshTokens.revokeByClient(clientId, client);
    await dropUnusedCodes(client, clientId);
  }
}
