import { randomUUID } from 'node:crypto';
import { Logger } from '@nestjs/common';
import type { Pool } from 'pg';
import { beforeAll, describe, expect, it, onTestFinished } from 'vitest';
import { ACTOR, appInput, editApp } from '../../test/apps.js';
import { eventsIn, refuseEvents } from '../../test/audit.js';
import { untilBlockedBy } from '../../test/locks.js';
import { usePgTestDb } from '../../test/test-db.js';
import type { Action } from '../audit/audit-event.js';
import { AuditLog } from '../audit/audit-log.js';
import { inTransaction } from '../db/pool.js';
import { PageException } from '../http/error-pages.filter.js';
import type { ClientAuth } from '../oauth/client-auth.js';
import { OAuthError } from '../oauth/errors.js';
import { sha256Hex } from '../opaque.js';
import { PgRefreshTokenStore } from '../tokens/pg-refresh-token.store.js';
import type { AppInput } from './app-input.js';
import { AppsRepository } from './apps.repository.js';
import { AppChanged, AppsService, settingsDigest } from './apps.service.js';

const db = usePgTestDb();
Logger.overrideLogger(false); // each change of an app logs a line

let pool: Pool;
let apps: AppsRepository;
let service: AppsService;
beforeAll(async () => {
  pool = await db.freshPool();
  apps = new AppsRepository(pool);
  service = new AppsService(pool, apps, new PgRefreshTokenStore(pool, new AuditLog(pool)));
});

const create = (changes: Partial<AppInput> = {}) => service.create(appInput(changes), ACTOR);
const createService = () =>
  create({ type: 'service', redirectUris: [], audience: 'https://api.example' });
const statusOf = (promise: Promise<unknown>) =>
  promise.then(
    () => 'done',
    (error: unknown) => (error instanceof PageException ? error.getStatus() : error),
  );

async function addCode(clientId: string, usedAt: number | null = null): Promise<string> {
  const [userId, hash] = [randomUUID(), randomUUID()];
  await pool.query(
    `INSERT INTO users (id, email, name, password_hash) VALUES ($1, $2, 'Ada', 'h')`,
    [userId, `${userId}@example.com`],
  );
  await pool.query(
    `INSERT INTO authorization_codes (code_hash, client_id, redirect_uri, code_challenge, scope,
       user_id, sid, auth_time_ms, amr, expires_at, used_at)
     VALUES ($1, $2, 'https://app.example/cb', 'x', '{openid}', $3, $4, 1, '{pwd}', 2, $5)`,
    [hash, clientId, userId, randomUUID(), usedAt],
  );
  return hash;
}
const codesOf = async (clientId: string): Promise<string[]> => {
  const sql = 'SELECT code_hash FROM authorization_codes WHERE client_id = $1';
  return (await pool.query(sql, [clientId])).rows.map(row => row.code_hash);
};

const eventsOf = async (clientId: string, action: Action) =>
  (await eventsIn(pool)).filter(row => row.client_id === clientId && row.action === action);

describe('AppsService.create', () => {
  it('stores the secret as a hash and gives none to public apps', async () => {
    for (const { app, secret } of [await create(), await createService()]) {
      expect(secret).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(app.secretHash).toBe(sha256Hex(secret!));
      const { rows } = await pool.query('SELECT * FROM apps WHERE client_id = $1', [app.clientId]);
      expect(JSON.stringify(rows)).not.toContain(secret);
    }
    const created = await create({ type: 'public' });
    expect(created).not.toHaveProperty('secret');
    expect(created.app.secretHash).toBeNull();
  });

  it('returns the app as it is stored', async () => {
    const input = appInput({
      type: 'public',
      redirectUris: ['https://app.example/cb', 'com.example.app:/cb'],
      postLogoutRedirectUris: ['https://app.example/bye'],
      audience: 'https://api.example',
      extraScopes: ['notes:read'],
      refreshEnabled: false,
    });
    const { app } = await service.create(input, ACTOR);
    expect(app).toEqual({
      ...input,
      clientId: expect.any(String),
      secretHash: null,
      disabled: false,
      createdAt: expect.any(Date),
    });
    expect(await apps.findByClientId(app.clientId)).toEqual(app);
    expect(await apps.list()).toContainEqual(app);
  });
});

describe('AppsRepository', () => {
  it.each(['', 'app', '\u0000', `${randomUUID()}\u0000`, randomUUID().toUpperCase(), randomUUID()])(
    'finds nothing for %j',
    async id => {
      expect(await apps.findByClientId(id)).toBeUndefined();
    },
  );

  it('lists the oldest first', async () => {
    const [one, two] = [(await create()).app.clientId, (await create()).app.clientId];
    const ids = (await apps.list()).map(app => app.clientId);
    expect(ids.indexOf(one)).toBeGreaterThanOrEqual(0);
    expect(ids.indexOf(one)).toBeLessThan(ids.indexOf(two));
  });

  it('allows the web origins of enabled public apps only', async () => {
    const name = randomUUID();
    const { app } = await create({
      type: 'public',
      redirectUris: [
        `https://${name.toUpperCase()}.example:443/a`,
        `https://${name}.example/b`,
        `http://localhost:4100/cb`,
        `com.example.app:/cb`,
      ],
    });
    const { rows } = await pool.query('SELECT cors_origins FROM apps WHERE client_id = $1', [
      app.clientId,
    ]);
    expect(rows[0].cors_origins).toEqual([`https://${name}.example`, 'http://localhost:4100']);
    expect(await apps.isPublicOrigin(`https://${name}.example`)).toBe(true);
    expect(await apps.isPublicOrigin('http://localhost:4100')).toBe(true);
    for (const other of [
      'null',
      '',
      '\u0000',
      `https://${name}.example/\u0000`,
      'com.example.app:',
      `http://${name}.example`,
    ]) {
      expect(await apps.isPublicOrigin(other), other).toBe(false);
    }
    await service.setDisabled(app.clientId, true, ACTOR);
    expect(await apps.isPublicOrigin(`https://${name}.example`)).toBe(false);

    const web = await create({ redirectUris: [`https://web-${name}.example/cb`] });
    expect(await apps.isPublicOrigin(`https://web-${name}.example`)).toBe(false);
    // Whatever the column says.
    await pool.query('UPDATE apps SET cors_origins = $2 WHERE client_id = $1', [
      web.app.clientId,
      [`https://web-${name}.example`],
    ]);
    expect(await apps.isPublicOrigin(`https://web-${name}.example`)).toBe(false);
  });
});

describe('AppsService.update', () => {
  it('changes everything but the type, the secret and the id', async () => {
    const { app } = await create({ type: 'public', redirectUris: ['https://old.example/cb'] });
    const input = appInput({
      name: 'Renamed',
      type: 'public',
      redirectUris: ['https://new.example/cb'],
      postLogoutRedirectUris: ['https://new.example/bye'],
      audience: 'https://api.example',
      extraScopes: ['a'],
      refreshEnabled: false,
    });
    const updated = await editApp(service, app.clientId, input);
    expect(updated).toEqual({ ...app, ...input });
    expect(await apps.findByClientId(app.clientId)).toEqual(updated);
    expect(await apps.isPublicOrigin('https://new.example')).toBe(true);
    expect(await apps.isPublicOrigin('https://old.example')).toBe(false);
  });

  it('refuses another type', async () => {
    const { app } = await create();
    const change = editApp(service, app.clientId, appInput({ name: 'Other', type: 'public' }));
    expect(await statusOf(change)).toBe(400);
    expect(await apps.findByClientId(app.clientId)).toEqual(app);
  });

  it('refuses an edit made from other settings than the stored ones, and does nothing', async () => {
    const { app } = await create();
    const opened = settingsDigest(app);
    const saved = await service.update(app.clientId, appInput({ name: 'First' }), opened, ACTOR);
    const code = await addCode(app.clientId);
    const input = appInput({ name: 'Second' });
    for (const digest of [opened, '', settingsDigest(app).toUpperCase()]) {
      await expect(service.update(app.clientId, input, digest, ACTOR)).rejects.toThrow(AppChanged);
    }
    expect(await apps.findByClientId(app.clientId)).toEqual(saved);
    expect(await codesOf(app.clientId)).toEqual([code]);
    await service.update(app.clientId, input, settingsDigest(saved), ACTOR);
  });

  it('saves one of two edits made from the same settings at once', async () => {
    const { app } = await create();
    const names = ['One', 'Two', 'Three', 'Four'];
    const all = await Promise.allSettled(
      names.map(name =>
        service.update(app.clientId, appInput({ name }), settingsDigest(app), ACTOR),
      ),
    );
    const [saved, ...others] = all.flatMap(result =>
      result.status === 'fulfilled' ? [result.value] : [],
    );
    expect(others).toEqual([]);
    expect(await apps.findByClientId(app.clientId)).toEqual(saved);
    for (const result of all) {
      if (result.status === 'rejected') expect(result.reason).toBeInstanceOf(AppChanged);
    }
    const events = await eventsOf(app.clientId, 'app.update');
    expect(events.map(({ details }) => details)).toEqual([
      { changes: { name: { before: app.name, after: saved!.name } } },
    ]);
  });
});

describe('settingsDigest', () => {
  it('changes with everything that the edit form changes, and with nothing else', async () => {
    const { app } = await create({ extraScopes: ['a', 'b'] });
    const digest = settingsDigest(app);
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    const changes: Partial<AppInput>[] = [
      { name: 'Other' },
      { redirectUris: [] },
      { postLogoutRedirectUris: app.redirectUris as string[], redirectUris: [] },
      { audience: '' },
      { extraScopes: ['b', 'a'] },
      { extraScopes: ['a b'] },
      { refreshEnabled: false },
    ];
    const digests = changes.map(change => settingsDigest({ ...app, ...change }));
    expect(new Set([digest, ...digests]).size).toBe(changes.length + 1);
    await service.setDisabled(app.clientId, true, ACTOR);
    await service.regenerateSecret(app.clientId, ACTOR);
    expect(settingsDigest(await service.existing(app.clientId))).toBe(digest);
  });
});

describe('AppsService', () => {
  it('takes back the codes that nobody redeemed yet, when an app is edited or disabled', async () => {
    const { app } = await create();
    const other = (await create()).app;
    const kept = await addCode(other.clientId);
    const used = await addCode(app.clientId, 1);
    const id = app.clientId;
    for (const edit of [
      () => editApp(service, id, appInput()),
      () => service.setDisabled(id, true, ACTOR),
    ]) {
      await addCode(id);
      await edit();
      expect(await codesOf(id)).toEqual([used]); // a used one is how a replay is detected
    }
    expect(await codesOf(other.clientId)).toEqual([kept]);
  });

  it('enables a disabled app again', async () => {
    const { app } = await create();
    await service.setDisabled(app.clientId, true, ACTOR);
    expect(await apps.findByClientId(app.clientId)).toMatchObject({ disabled: true });
    await service.setDisabled(app.clientId, false, ACTOR);
    expect(await apps.findByClientId(app.clientId)).toEqual(app);
  });

  it('deletes an app with its codes', async () => {
    const { app } = await create();
    await addCode(app.clientId, 1);
    await service.delete(app.clientId, ACTOR);
    expect(await apps.findByClientId(app.clientId)).toBeUndefined();
    expect(await codesOf(app.clientId)).toEqual([]);
  });

  it('answers 404 for an unknown id', async () => {
    for (const id of [randomUUID(), 'nope', '\u0000']) {
      expect(await statusOf(service.update(id, appInput(), 'x', ACTOR))).toBe(404);
      expect(await statusOf(service.regenerateSecret(id, ACTOR))).toBe(404);
      expect(await statusOf(service.setDisabled(id, true, ACTOR))).toBe(404);
      expect(await statusOf(service.delete(id, ACTOR))).toBe(404);
    }
  });

  it('gives a public app no secret, also later', async () => {
    const { app } = await create({ type: 'public' });
    expect(await statusOf(service.regenerateSecret(app.clientId, ACTOR))).toBe(400);
    expect(await apps.findByClientId(app.clientId)).toEqual(app);
  });
});

describe('the event of a change', () => {
  const edit = (id: string) => editApp(service, id, appInput({ name: 'Renamed' }));

  it.each([
    ['app.update', edit],
    ['app.disable', (id: string) => service.setDisabled(id, true, ACTOR)],
    ['app.delete', (id: string) => service.delete(id, ACTOR)],
  ] as const)(
    'keeps the codes of the app too when it cannot be written: %s',
    async (action, run) => {
      const { app } = await create();
      const code = await addCode(app.clientId);
      onTestFinished(await refuseEvents(pool, action));
      await expect(run(app.clientId)).rejects.toThrow('violates check constraint');
      expect(await apps.findByClientId(app.clientId)).toEqual(app);
      expect(await codesOf(app.clientId)).toEqual([code]);
    },
  );

  it('has the app as an edit left it that the deletion waited for', async () => {
    const { clientId } = (await create()).app;
    let deleted: Promise<void> | undefined;
    await inTransaction(pool, async client => {
      await client.query(`UPDATE apps SET name = 'Renamed' WHERE client_id = $1`, [clientId]);
      deleted = service.delete(clientId, ACTOR);
      await untilBlockedBy(pool, client);
    });
    await deleted;
    expect(await eventsOf(clientId, 'app.delete')).toMatchObject([
      { app_name: 'Renamed', details: { changes: { name: { before: 'Renamed' } } } },
    ]);
  });

  it('compares with the app as the change before it left it', async () => {
    const { clientId } = (await create()).app;
    let disabled: Promise<void> | undefined;
    await inTransaction(pool, async client => {
      await client.query('UPDATE apps SET disabled = true WHERE client_id = $1', [clientId]);
      disabled = service.setDisabled(clientId, true, ACTOR);
      await untilBlockedBy(pool, client);
    });
    await disabled;
    expect(await eventsOf(clientId, 'app.disable')).toMatchObject([
      { details: { unchanged: true } },
    ]);
  });

  it('is not written when the change is refused', async () => {
    const { clientId } = (await create({ type: 'public' })).app;
    const before = await eventsIn(pool);
    expect(await statusOf(service.regenerateSecret(clientId, ACTOR))).toBe(400);
    expect(await statusOf(edit(clientId))).toBe(400); // another type
    for (const id of [randomUUID(), 'nope']) {
      expect(await statusOf(service.setDisabled(id, true, ACTOR))).toBe(404);
      expect(await statusOf(service.delete(id, ACTOR))).toBe(404);
    }
    expect(await eventsIn(pool)).toEqual(before);
  });
});

describe('AppsService.authenticate', () => {
  const FAILED = expect.objectContaining({ code: 'invalid_client' });
  const failure = async (auth: ClientAuth): Promise<OAuthError> => {
    const error: unknown = await service.authenticate(auth).then(
      () => expect.unreachable(),
      (reason: unknown) => reason,
    );
    expect(error).toBeInstanceOf(OAuthError);
    return error as OAuthError;
  };

  it('accepts the secret of a web or service app, by either method', async () => {
    for (const { app, secret } of [await create(), await createService()]) {
      const auth = { clientId: app.clientId, secret: secret! };
      expect(await service.authenticate({ ...auth, method: 'basic' })).toEqual(app);
      expect(await service.authenticate({ ...auth, method: 'post' })).toEqual(app);
    }
  });

  it('replaces the secret at once', async () => {
    const { app, secret } = await create();
    const next = await service.regenerateSecret(app.clientId, ACTOR);
    expect(next).not.toBe(secret);
    const auth = { clientId: app.clientId, method: 'basic' as const };
    expect(await failure({ ...auth, secret: secret! })).toEqual(FAILED);
    expect(await service.authenticate({ ...auth, secret: next })).toMatchObject({
      secretHash: sha256Hex(next),
    });
  });

  it('refuses a web app without its secret', async () => {
    const { app, secret } = await create();
    const { clientId } = app;
    expect(await failure({ clientId, method: 'none' })).toEqual(FAILED);
    expect(await failure({ clientId, method: 'none', secret: secret! })).toEqual(FAILED);
    expect(await failure({ clientId, method: 'basic' })).toEqual(FAILED);
    expect(await failure({ clientId, method: 'basic', secret: '' })).toEqual(FAILED);
    expect(await failure({ clientId, method: 'basic', secret: app.secretHash! })).toEqual(FAILED);
  });

  it('accepts a public app only without a secret, also an empty one', async () => {
    const { app } = await create({ type: 'public' });
    const { clientId } = app;
    expect(await service.authenticate({ clientId, method: 'none' })).toEqual(app);
    expect(await failure({ clientId, method: 'basic', secret: '' })).toEqual(FAILED);
    expect(await failure({ clientId, method: 'post', secret: 'x' })).toEqual(FAILED);
  });

  it('says the same for unknown, disabled and wrong secret', async () => {
    const { app, secret } = await create();
    const { clientId } = app;
    const wrong = await failure({ clientId, method: 'basic', secret: 'wrong' });
    const unknown = await failure({ clientId: randomUUID(), method: 'basic', secret: 'wrong' });
    const malformed = await failure({ clientId: '\u0000', method: 'none' });
    await service.setDisabled(clientId, true, ACTOR);
    const disabled = await failure({ clientId, method: 'basic', secret: secret! });
    for (const error of [unknown, malformed, disabled]) expect(error).toEqual(wrong);
  });
});
