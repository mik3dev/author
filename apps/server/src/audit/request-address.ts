import { AsyncLocalStorage } from 'node:async_hooks';
import type { NextFunction, Request, Response } from 'express';

const addresses = new AsyncLocalStorage<string | undefined>();

/** Keeps the address of the request for the events written in it, so that no caller can forget it. */
export function withRequestAddress(req: Request, res: Response, next: NextFunction): void {
  addresses.run(req.ip, next);
}

/** The address of the request under way. Undefined outside of one. */
export const requestAddress = (): string | undefined => addresses.getStore();
