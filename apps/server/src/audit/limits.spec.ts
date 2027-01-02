import { describe, expect, it } from 'vitest';
import { HourlyCap, OnceAMinute } from './limits.js';

const HOUR = 3_600_000;
const START = 1_800_000_000_000;

describe('HourlyCap', () => {
  const takes = (cap: HourlyCap, times: number, nowMs: number) =>
    Array.from({ length: times }, () => cap.take(nowMs));
  const stores = (times: number) => Array.from({ length: times }, () => 'store');

  it('stores 1,000, says so once, and then skips', () => {
    const cap = new HourlyCap(1000);
    expect(takes(cap, 1003, START)).toEqual([...stores(1000), 'say-so', 'skip', 'skip']);
  });

  it('starts again an hour after the first of the window, whenever the others came', () => {
    const cap = new HourlyCap(2);
    expect(cap.take(START)).toBe('store');
    expect(takes(cap, 3, START + HOUR - 1)).toEqual(['store', 'say-so', 'skip']);
    expect(takes(cap, 4, START + HOUR)).toEqual(['store', 'store', 'say-so', 'skip']);
    expect(cap.take(START + 2 * HOUR - 1)).toBe('skip');
    expect(cap.take(START + 2 * HOUR)).toBe('store');
  });

  it('starts again when somebody sets the clock back', () => {
    const cap = new HourlyCap(1);
    expect(takes(cap, 2, START)).toEqual(['store', 'say-so']);
    expect(cap.take(START - 24 * HOUR)).toBe('store');
  });
});

describe('OnceAMinute', () => {
  it('takes a key again after a minute, and not before', () => {
    const once = new OnceAMinute();
    expect(once.take('ada', START)).toBe(true);
    expect(once.take('ada', START + 59_999)).toBe(false);
    expect(once.take('ada', START + 60_000)).toBe(true); // counted from the one it took
    expect(once.take('ada', START + 119_999)).toBe(false);
  });

  it('counts each key apart', () => {
    const once = new OnceAMinute();
    expect(once.take('ada', START)).toBe(true);
    expect(once.take('eve', START + 1)).toBe(true);
    expect(once.take('ada', START + 2)).toBe(false);
  });

  it('holds up no key for longer when somebody sets the clock back', () => {
    const once = new OnceAMinute();
    once.take('ada', START);
    expect(once.take('ada', START - HOUR)).toBe(true);
    expect(once.take('eve', START - HOUR + 30_000)).toBe(true);
    once.take('bob', START - HOUR + 10_000); // a little back, and not in order any more
    expect(once.take('bob', START - HOUR + 70_000)).toBe(true);
    once.take('eve', START);
    expect(once.size).toBe(1);
  });

  it('gives back one that came to nothing, unless it was taken again since', () => {
    const once = new OnceAMinute();
    once.take('ada', START);
    once.giveBack('ada', START);
    expect(once.take('ada', START + 1)).toBe(true);
    once.giveBack('ada', START);
    expect(once.take('ada', START + 2)).toBe(false);
  });

  it('forgets the keys that are over', () => {
    const once = new OnceAMinute();
    for (let i = 0; i < 100; i++) once.take(`user ${i}`, START + i);
    once.take('user 0', START + 60_000); // the oldest becomes the newest
    expect(once.size).toBe(100);
    once.take('ada', START + 60_050);
    expect(once.size).toBe(51); // users 51 to 99, user 0 and ada
    once.take('eve', START + 10 * HOUR);
    expect(once.size).toBe(1);
  });
});
