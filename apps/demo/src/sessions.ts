import { randomBytes } from 'node:crypto';
import type { Credentials, LoginResult, PendingLogin } from './oidc.js';

/**
 * What the demo keeps about one browser: the pasted credentials, a login on its way, and the last
 * one that worked, tokens included. The browser gets only the id.
 *
 * Never changed, only replaced. Whoever waited for author has to look again, because other clicks
 * may have come first: a login whether `attempt` is still its own, a refresh whether `result` is
 * still the one that it is for. Each leaves the other's part as it finds it.
 */
export interface DemoSession {
  credentials: Credentials;
  /** Which login is the latest: each one that starts puts its own here. */
  attempt?: symbol;
  pending?: PendingLogin;
  result?: LoginResult;
}

const TTL_MS = 60 * 60 * 1000;
const MAX_SESSIONS = 1000;

interface Entry {
  /** None any more after "Log out". */
  session?: DemoSession;
  /** After "Log out": where its browser has to go. */
  exit?: string;
  expiresAt: number;
}

export class Sessions {
  // Known limit: one process, in memory: a restart forgets everyone, and beyond `max` sessions the
  // oldest is dropped, expired or not. A shared store if the demo ever had real users.
  private readonly entries = new Map<string, Entry>();

  constructor(
    private readonly ttlMs = TTL_MS,
    private readonly max = MAX_SESSIONS,
  ) {}

  /** A new session under a new id, which is what goes into the cookie. */
  create(session: DemoSession): string {
    this.dropExpired(); // their secrets should not wait for a cookie that may never return
    const id = randomBytes(32).toString('base64url');
    this.entries.set(id, { session, expiresAt: Date.now() + this.ttlMs });
    // A Map lists its keys in the order they came in.
    for (const oldest of this.entries.keys()) {
      if (this.entries.size <= this.max) break;
      this.entries.delete(oldest);
    }
    return id;
  }

  get size(): number {
    return this.entries.size;
  }

  get(id: string | undefined): DemoSession | undefined {
    return this.live(id)?.session;
  }

  /** Changes what a live session holds; it expires when it would have. */
  replace(id: string, session: DemoSession): void {
    const entry = this.live(id);
    if (entry?.session) this.entries.set(id, { ...entry, session });
  }

  /** Ends a session, and keeps for the rest of its time only where its browser has to go. */
  leave(id: string, exit: string): void {
    const entry = this.live(id);
    if (entry) this.entries.set(id, { exit, expiresAt: entry.expiresAt });
  }

  /** Where the browser of a session that ended with `leave` has to go. */
  exitOf(id: string | undefined): string | undefined {
    return this.live(id)?.exit;
  }

  remove(id: string | undefined): void {
    if (id !== undefined) this.entries.delete(id);
  }

  private live(id: string | undefined): Entry | undefined {
    const entry = id === undefined ? undefined : this.entries.get(id);
    if (id === undefined || entry === undefined) return undefined;
    if (entry.expiresAt > Date.now()) return entry;
    this.entries.delete(id);
    return undefined;
  }

  /** All live as long, and a replacement keeps its place: the entries are in the order they expire. */
  private dropExpired(): void {
    for (const [id, { expiresAt }] of this.entries) {
      if (expiresAt > Date.now()) return;
      this.entries.delete(id);
    }
  }
}
