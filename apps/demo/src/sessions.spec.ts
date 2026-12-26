import { afterEach, describe, expect, it, vi } from 'vitest';
import { Sessions } from './sessions.js';

const session = (clientId: string) => ({ credentials: { clientId, clientSecret: '' } });

describe('the sessions', () => {
  afterEach(() => vi.useRealTimers());

  it('gives each one its own id of 32 random bytes', () => {
    const sessions = new Sessions();
    const [a, b] = [sessions.create(session('a')), sessions.create(session('b'))];
    expect(a).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(a).not.toBe(b);
    expect(sessions.get(a)).toEqual(session('a'));
    expect(sessions.get('other')).toBeUndefined();
    expect(sessions.get(undefined)).toBeUndefined();
  });

  it('forgets one that expired, also after a replacement', () => {
    vi.useFakeTimers();
    const sessions = new Sessions(1000);
    const id = sessions.create(session('a'));
    vi.advanceTimersByTime(999);
    sessions.replace(id, session('b'));
    expect(sessions.get(id)).toEqual(session('b'));
    vi.advanceTimersByTime(1);
    expect(sessions.get(id)).toBeUndefined();
  });

  it('lets go of the expired ones when a new one arrives', () => {
    vi.useFakeTimers();
    const sessions = new Sessions(1000);
    sessions.create(session('a'));
    vi.advanceTimersByTime(500);
    const b = sessions.create(session('b'));
    sessions.replace(b, session('b2'));
    vi.advanceTimersByTime(500);
    sessions.create(session('c')); // `a` has expired, `b` not yet
    expect(sessions.size).toBe(2);
    expect(sessions.get(b)).toEqual(session('b2'));
  });

  it('does not bring back what was removed', () => {
    const sessions = new Sessions();
    const id = sessions.create(session('a'));
    sessions.remove(id);
    sessions.replace(id, session('a'));
    expect(sessions.get(id)).toBeUndefined();
  });

  it('keeps only the address of one that logged out, for as long as it would have lived', () => {
    vi.useFakeTimers();
    const sessions = new Sessions(1000);
    const id = sessions.create(session('a'));
    expect(sessions.exitOf(id)).toBeUndefined();
    vi.advanceTimersByTime(999);
    sessions.leave(id, 'https://author.example/end-session');
    expect(sessions.exitOf(id)).toBe('https://author.example/end-session');
    expect(sessions.get(id)).toBeUndefined();
    sessions.replace(id, session('a')); // whoever comes late does not bring it back
    expect(sessions.get(id)).toBeUndefined();
    expect(sessions.exitOf(id)).toBe('https://author.example/end-session');
    vi.advanceTimersByTime(1);
    expect(sessions.exitOf(id)).toBeUndefined();
    sessions.leave('other', 'https://author.example/end-session');
    expect([sessions.size, sessions.exitOf('other'), sessions.exitOf(undefined)]).toEqual([
      0,
      undefined,
      undefined,
    ]);
  });

  it('drops the oldest beyond the maximum', () => {
    const sessions = new Sessions(1000, 2);
    const ids = ['a', 'b', 'c'].map(name => sessions.create(session(name)));
    expect(ids.map(id => sessions.get(id) !== undefined)).toEqual([false, true, true]);
  });
});
