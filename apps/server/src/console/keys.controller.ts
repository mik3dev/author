import { Controller, Get, Post, Query, Redirect, Req, Res } from '@nestjs/common';
import type { Response } from 'express';
import { logEvent } from '../events.js';
import { formField } from '../http/params.js';
import {
  DbKeyStore,
  type KeyLine,
  type KeySummary,
  RotationClockError,
  RotationTooSoonError,
} from '../keys/db-key-store.js';
import type { AdminRequest } from '../sso/admin.guard.js';
import { consolePages, pushUrl, timeView } from './page.js';

const KEYS = '/console/keys';
const render = consolePages('keys');
// What a redirect may ask the page to say. Only these words.
const NOTICES = new Map([['rotated', 'Keys rotated.']]);
const PURPOSES: Record<KeyLine, string> = { access: 'Access tokens', id: 'ID tokens' };
const STATUSES: Record<KeySummary['status'], string> = {
  active: 'Active',
  next: 'Next',
  retiring: 'Retiring',
};
const MINUTE_MS = 60_000;

/** Never the key itself, not even the public one. */
const keyView = ({ kid, status, createdAtMs, verifiesUntilMs }: KeySummary) => ({
  kid,
  status: STATUSES[status],
  created: timeView(new Date(createdAtMs)),
  until: verifiesUntilMs === null ? undefined : timeView(new Date(verifiesUntilMs)),
});

const linesOf = (keys: KeySummary[]) =>
  (Object.keys(PURPOSES) as KeyLine[]).map(line => {
    const own = keys.filter(key => key.line === line);
    return { line, purpose: PURPOSES[line], alg: own[0]?.alg, keys: own.map(keyView) };
  });

/** Rounded up: at the minute that the page shows, a rotation is possible. */
const fromMinute = (ms: number) => timeView(new Date(Math.ceil(ms / MINUTE_MS) * MINUTE_MS));

/** What the page says about a rotation that was refused. Undefined for any other error. */
function refusalOf(error: unknown) {
  if (error instanceof RotationTooSoonError) {
    const { retryAtMs, retryAfterSec } = error;
    return { status: 429, retryAfterSec, at: fromMinute(retryAtMs) };
  }
  if (error instanceof RotationClockError) {
    const last = timeView(new Date(error.lastRotationMs));
    return { status: 409, last, at: fromMinute(error.retryAtMs) };
  }
  return undefined;
}

/** The signing keys, and the button that rotates them. */
@Controller('console/keys')
export class KeysController {
  constructor(private readonly keys: DbKeyStore) {}

  @Get()
  async list(@Query() query: object, @Res() res: Response): Promise<void> {
    await this.page(res, { notice: NOTICES.get(formField(query, 'notice') ?? '') });
  }

  /** The address of the form post, asked for again. Changes nothing. */
  @Get('rotate')
  @Redirect(KEYS, 303)
  leave(): void {}

  @Post('rotate')
  async rotate(@Req() req: AdminRequest, @Res() res: Response): Promise<void> {
    try {
      await this.keys.rotate();
    } catch (error) {
      const refusal = refusalOf(error);
      if (refusal === undefined) throw error;
      if (refusal.retryAfterSec !== undefined) {
        res.set('Retry-After', String(refusal.retryAfterSec));
      }
      return this.page(pushUrl(res.status(refusal.status), KEYS), { refusal });
    }
    const active = (await this.keys.list()).filter(key => key.status === 'active');
    const kidOf = (line: KeyLine): string => active.find(key => key.line === line)!.kid;
    logEvent('keys.rotated', {
      adminId: req.admin.id,
      accessKid: kidOf('access'),
      idKid: kidOf('id'),
    });
    res.redirect(303, `${KEYS}?notice=rotated`);
  }

  private async page(res: Response, page: object): Promise<void> {
    const lines = linesOf(await this.keys.list());
    render(res, 'keys', { title: 'Signing keys', lines, ...page });
  }
}
