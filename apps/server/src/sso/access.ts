import { SetMetadata } from '@nestjs/common';
import type { User } from '../users/users.repository.js';

export type Access = 'admin' | 'auditor' | 'user';

export const ACCESS = 'author:access';

/**
 * Who may open a route. Without it, administrators only. Administrators may open all of them.
 * For a route and not for a controller, where `AdminGuard` does not read it.
 */
export const AccessFor = (who: Exclude<Access, 'admin'>) => SetMetadata(ACCESS, who);

/** Whether a signed-in user may open what is for `who`. Anything but the two words is for administrators. */
export function mayOpen({ isAdmin, isAuditor }: User, who: unknown): boolean {
  if (isAdmin) return true;
  if (who === 'auditor') return isAuditor;
  return who === 'user';
}
