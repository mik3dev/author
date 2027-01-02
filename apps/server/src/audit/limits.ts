const HOUR_MS = 3_600_000;
const MINUTE_MS = 60_000;

/** Also when somebody sets the clock back: a limit must not last until it has caught up. */
const isOver = (sinceMs: number, nowMs: number, lengthMs: number): boolean =>
  Math.abs(nowMs - sinceMs) >= lengthMs;

/** So many an hour, all in one. The hour starts with the first one. In the memory of this process. */
export class HourlyCap {
  private startMs = -Infinity;
  private taken = 0;

  constructor(private readonly limit: number) {}

  /** `say-so` for the first one past the limit, and `skip` for the rest of that hour. */
  take(nowMs: number): 'store' | 'say-so' | 'skip' {
    if (isOver(this.startMs, nowMs, HOUR_MS)) {
      this.startMs = nowMs;
      this.taken = 0;
    }
    this.taken += 1;
    if (this.taken <= this.limit) return 'store';
    return this.taken === this.limit + 1 ? 'say-so' : 'skip';
  }
}

/** One a minute for each key, in the memory of this process. */
export class OnceAMinute {
  /** When each key was taken, the oldest first. Changed in place: nothing else sees it. */
  private readonly takenMs = new Map<string, number>();

  /** How many keys it remembers: those of the last minute. */
  get size(): number {
    return this.takenMs.size;
  }

  take(key: string, nowMs: number): boolean {
    this.forgetOver(nowMs);
    const sinceMs = this.takenMs.get(key);
    if (sinceMs !== undefined && !isOver(sinceMs, nowMs, MINUTE_MS)) return false;
    this.takenMs.delete(key); // so that it goes to the end
    this.takenMs.set(key, nowMs);
    return true;
  }

  /** For one taken at `takenMs` that came to nothing: the next one does not have to wait. */
  giveBack(key: string, takenMs: number): void {
    if (this.takenMs.get(key) === takenMs) this.takenMs.delete(key);
  }

  private forgetOver(nowMs: number): void {
    for (const [key, takenMs] of this.takenMs) {
      if (!isOver(takenMs, nowMs, MINUTE_MS)) return;
      this.takenMs.delete(key);
    }
  }
}
