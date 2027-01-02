import { Inject, Injectable } from '@nestjs/common';
import type { Pool, PoolClient } from 'pg';
import { type AppRecord, AppsRepository } from '../apps/apps.repository.js';
import { recordAppSignIn } from '../audit/record.js';
import { SERVER_CONFIG, type ServerConfig } from '../config.js';
import { inTransaction, PG_POOL } from '../db/pool.js';
import { PageException } from '../http/error-pages.filter.js';
import {
  type AuthorizationRequest,
  authorizationResponseUrl,
  isStillValid,
  type StoredRequest,
} from '../oauth/authorize-request.js';
import type { OAuthErrorCode } from '../oauth/errors.js';
import { newOpaque } from '../opaque.js';
import { type SsoSession, SsoService } from '../sso/sso.service.js';
import { type CodeGrant, CodeStore } from '../tokens/code-store.js';

export interface PendingRequest extends StoredRequest {
  app: AppRecord;
}

/** What the app is told when the user does not get to see a page. */
const REFUSALS = {
  login_required: 'The user must sign in.',
  interaction_required: 'The user must confirm that they want to continue.',
} as const satisfies Partial<Record<OAuthErrorCode, string>>;

/** Ends a transaction without consuming the request. Never leaves this file. */
class SessionGone extends Error {}

export const startAgain = (): PageException =>
  new PageException(400, {
    title: 'Start again from your app',
    text: 'This sign-in is no longer valid: it was already used, or it took too long.',
  });

/** An address of the login, for the authorization request it belongs to, if any. */
export const withRequest = (path: string, id: string | undefined): string =>
  id === undefined ? path : `${path}?request=${id}`;

const isValidFor = (
  request: Parameters<typeof isStillValid>[0],
  app: AppRecord | undefined,
): app is AppRecord => app !== undefined && !app.disabled && isStillValid(request, app);

/** Authorization requests, from `/authorize` until the app has exchanged their code. */
@Injectable()
export class AuthorizationFlow {
  constructor(
    @Inject(PG_POOL) private readonly pool: Pool,
    private readonly apps: AppsRepository,
    private readonly sso: SsoService,
    private readonly codes: CodeStore,
    @Inject(SERVER_CONFIG) private readonly config: Pick<ServerConfig, 'issuer' | 'ttl'>,
  ) {}

  /** Returns the id that the login page is opened with. */
  async save(request: AuthorizationRequest): Promise<string> {
    const id = newOpaque();
    const now = Date.now();
    await this.pool.query(
      `INSERT INTO authorization_requests (id, request, created_at_ms, expires_at)
       VALUES ($1, $2, $3, $4)`,
      [id, JSON.stringify(request), now, now + this.config.ttl.requestSec * 1000],
    );
    return id;
  }

  /** Undefined also when the app changed, and would not be allowed to make this request now. */
  async load(id: string): Promise<PendingRequest | undefined> {
    const { rows } = await this.pool.query<Omit<PendingRequest, 'app'>>(
      `SELECT request, created_at_ms AS "createdAtMs", confirmed_sid AS "confirmedSid"
         FROM authorization_requests WHERE id = $1 AND expires_at > $2`,
      [id, Date.now()],
    );
    const [stored] = rows;
    const app = stored && (await this.apps.findByClientId(stored.request.clientId));
    return stored && isValidFor(stored.request, app) ? { ...stored, app } : undefined;
  }

  /**
   * The user signed in for this request, or said yes to its app. It counts for no other request, and
   * for no other session: a `sid` never goes on to another user.
   */
  async confirm(id: string, { sid }: Pick<SsoSession, 'sid'>): Promise<void> {
    await this.pool.query('UPDATE authorization_requests SET confirmed_sid = $2 WHERE id = $1', [
      id,
      sid,
    ]);
  }

  /**
   * Answers the request with a code for the session, and returns where the browser goes: to the app,
   * or back to the login page when the session ended meanwhile, and then the request still waits.
   * Throws the "Start again" page when the request, or the app, is not valid any more.
   *
   * Whether the login is enough for the request is `nextStep`'s decision, before this.
   */
  async complete(id: string, session: SsoSession): Promise<string> {
    try {
      // Everything the code depends on is locked before it is made. So a logout, "disable user" or
      // app edit that comes at the same time either waits, and then removes the code, or is waited
      // for, and then there is none. The order is the one of every other transaction: user, session,
      // app, codes. The request goes first, because nobody else takes it together with another lock.
      // The event goes last: see its lock.
      return await inTransaction(this.pool, async client => {
        const request = await this.take(client, id);
        if (!(await this.sso.hold(client, session))) throw new SessionGone();
        await this.holdApp(client, request);
        const grant = grantOf(request, session);
        const code = await this.codes.create(grant, client);
        await recordAppSignIn(client, grant);
        return this.answer(request, { code });
      });
    } catch (error) {
      if (error instanceof SessionGone) return withRequest('/login', id);
      throw error;
    }
  }

  /** Answers the request with an error, and returns where the browser goes. */
  refuse(id: string, code: keyof typeof REFUSALS): Promise<string> {
    return inTransaction(this.pool, async client => {
      const request = await this.take(client, id);
      await this.holdApp(client, request);
      return this.answer(request, { error: code, error_description: REFUSALS[code] });
    });
  }

  /**
   * Whether what a code stands for is still true: the user, their session, and an app that may have
   * all of it. For after the tokens were stored. A logout, "disable user" or app edit that came
   * before then found nothing to revoke, and shows here; one that comes later finds the tokens.
   * Locked in the order of `complete`.
   */
  stillHolds(grant: CodeGrant, hasRefreshToken: boolean): Promise<boolean> {
    return inTransaction(this.pool, async client => {
      if (!(await this.sso.hold(client, grant))) return false;
      const app = await this.apps.hold(client, grant.clientId);
      return isValidFor(grant, app) && (app.refreshEnabled || !hasRefreshToken);
    });
  }

  /** Only one transaction gets the request. */
  private async take(client: PoolClient, id: string): Promise<AuthorizationRequest> {
    const { rows } = await client.query<{ request: AuthorizationRequest }>(
      'DELETE FROM authorization_requests WHERE id = $1 AND expires_at > $2 RETURNING request',
      [id, Date.now()],
    );
    if (rows[0] === undefined) throw startAgain();
    return rows[0].request;
  }

  private async holdApp(client: PoolClient, request: AuthorizationRequest): Promise<void> {
    if (!isValidFor(request, await this.apps.hold(client, request.clientId))) throw startAgain();
  }

  private answer(
    { redirectUri, state }: AuthorizationRequest,
    params: Record<string, string>,
  ): string {
    return authorizationResponseUrl(redirectUri, this.config.issuer, { ...params, state });
  }
}

const grantOf = (
  { clientId, redirectUri, codeChallenge, nonce, scope, audience }: AuthorizationRequest,
  { userId, sid, authTimeMs, amr }: SsoSession,
): CodeGrant => ({
  clientId,
  redirectUri,
  codeChallenge,
  nonce,
  scope,
  audience,
  userId,
  sid,
  authTimeMs,
  amr,
});
