import { Logger } from '@nestjs/common';

export type EventName =
  | 'login.succeeded'
  | 'login.failed'
  | 'logout'
  | 'password.changed'
  | 'refresh.reused'
  | 'code.replayed'
  | 'keys.rotated'
  | 'setup.completed'
  | 'admin.action';

const logger = new Logger('Event');

/** One structured log line per security event. Fields never hold secrets. */
export function logEvent(name: EventName, fields: Record<string, string | number | boolean>): void {
  // JSON escapes newlines, so a field cannot forge a second line.
  logger.log(JSON.stringify({ ...fields, event: name }));
}
