import type { EventName, Fields } from '../events.js';

/** What an event can say, in the order of §5.2 of the design. */
export const ACTIONS = [
  'setup.completed',
  'user.create',
  'user.disable',
  'user.enable',
  'user.reset-password',
  'user.end-sessions',
  'user.grant-admin',
  'user.revoke-admin',
  'user.grant-auditor',
  'user.revoke-auditor',
  'app.create',
  'app.update',
  'app.delete',
  'app.secret',
  'app.enable',
  'app.disable',
  'keys.rotated',
  'audit.exported',
  'login.succeeded',
  'app.sign-in',
  'password.changed',
  'logout',
  'login.failed',
  'refresh.reused',
  'code.replayed',
  'console.refused',
  'login.failures-skipped',
] as const;

export type Action = (typeof ACTIONS)[number];

/**
 * The events whose address is the one of whoever asked `/token`: the server of a web app, or whoever
 * holds the token of a public one, its user or a thief. The event does not tell which.
 */
export const ASKED_ON_TOKEN: ReadonlySet<Action> = new Set(['refresh.reused', 'code.replayed']);

/** Who does something, and in which session. */
export interface Actor {
  actorId: string;
  sid: string;
}

/** Never holds a secret, nor an email. */
export interface AuditEvent {
  action: Action;
  /** Why it failed. Not set: it did not. */
  reason?: string;
  actorId?: string;
  /** The user it is about. */
  userId?: string;
  clientId?: string;
  sid?: string;
  /** Only when the app is gone already. Otherwise it is looked up. */
  appName?: string;
  details?: Record<string, unknown>;
}

/** An event that the table has. */
export type StoredEvent = AuditEvent & { id: string; at: Date; ip: string | undefined };

type AdminAction = Exclude<Extract<Action, `user.${string}` | `app.${string}`>, 'app.sign-in'>;

const isAdminAction = (action: Action): action is AdminAction =>
  action !== 'app.sign-in' && /^(user|app)\./.test(action);

/** The name and the fields of its log line. Of the details, only the kids. */
export function lineOf(event: AuditEvent): { name: EventName; fields: Fields } {
  const { action, reason, actorId, userId, clientId } = event;
  if (isAdminAction(action)) {
    return { name: 'admin.action', fields: { action, userId, clientId, adminId: actorId } };
  }
  if (action === 'keys.rotated') {
    const { accessKid, idKid } = (event.details ?? {}) as { accessKid?: string; idKid?: string };
    return { name: action, fields: { adminId: actorId, accessKid, idKid } };
  }
  if (action === 'audit.exported') return { name: action, fields: { actorId, userId } };
  return { name: action, fields: { reason, userId, clientId } };
}
