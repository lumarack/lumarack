import { describe, expect, it } from 'vitest';
import { relativeTime } from './time';

const now = new Date('2026-11-30T14:00:00Z');
const ago = (ms: number) => new Date(now.getTime() - ms);

describe('relativeTime', () => {
  it.each([
    [0, 'just now'],
    [59_000, 'just now'],
    [60_000, '1 min ago'],
    [150_000, '2 min ago'],
    [3 * 3_600_000, '3 h ago'],
    [5 * 86_400_000, '5 d ago'],
  ])('%i ms ago is "%s"', (ms, want) => {
    expect(relativeTime(ago(ms), now)).toBe(want);
  });
});
