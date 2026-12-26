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

  it('does not bring back what was removed', () => {
    const sessions = new Sessions();
    const id = sessions.create(session('a'));
    sessions.remove(id);
    sessions.replace(id, session('a'));
    expect(sessions.get(id)).toBeUndefined();
  });

  it('drops the oldest beyond the maximum', () => {
    const sessions = new Sessions(1000, 2);
    const ids = ['a', 'b', 'c'].map(name => sessions.create(session(name)));
    expect(ids.map(id => sessions.get(id) !== undefined)).toEqual([false, true, true]);
  });
});
