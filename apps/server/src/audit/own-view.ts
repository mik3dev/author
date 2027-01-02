import type { AuditRow } from './audit.reader.js';
import { ASKED_ON_TOKEN } from './audit-event.js';

/** Whether the session and the address may be those of somebody else than the user. */
const isFromElsewhere = ({ action, actorId, userId }: AuditRow): boolean =>
  (actorId !== undefined && actorId !== userId) || // an administrator
  // Who signed in on that browser next, or anybody at it once the session had expired.
  (action === 'logout' && actorId === undefined) ||
  // The server of a web app, or whoever holds the token of a public one.
  ASKED_ON_TOKEN.has(action);

/**
 * An event as the user it is about may see it, in the page and in the file: not who else did it, nor
 * from where, and no details. What a row has is named here one by one, so that whatever is added to it
 * later stays out. `ownSentenceOf` needs the row as it was before this.
 */
export function ownView(row: AuditRow): AuditRow {
  const { id, at, action, outcome, reason, userId, userName, userEmail, clientId, appName } = row;
  const about = { id, at, action, outcome, reason, userId, userName, userEmail, clientId, appName };
  if (isFromElsewhere(row)) return { ...about, ip: undefined };
  const { actorId, actorName, actorEmail, sid, ip } = row;
  return { ...about, actorId, actorName, actorEmail, sid, ip };
}
