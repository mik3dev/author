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

type Fields = Record<string, string | number | boolean | undefined>;

/** One structured log line per security event. Fields never hold secrets; undefined ones are left out. */
export function logEvent(name: EventName, fields: Fields): void {
  // JSON escapes newlines, so a field cannot forge a second line.
  logger.log(JSON.stringify({ ...fields, event: name }));
}
