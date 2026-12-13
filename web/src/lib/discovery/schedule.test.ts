import { afterEach, describe, expect, it, vi } from 'vitest';
import { describeSchedule, minutesOf, toLocal, toUtc } from './schedule';

/** A Date whose getTimezoneOffset answers offset (minutes west of UTC, as JavaScript counts). */
const at = (offset: number) => {
  const d = new Date('2026-12-04T10:00:00Z');
  vi.spyOn(d, 'getTimezoneOffset').mockReturnValue(offset);
  return d;
};

afterEach(() => vi.restoreAllMocks());

describe('schedule times', () => {
  it('reads only HH:MM', () => {
    expect(minutesOf('02:30')).toBe(150);
    expect(minutesOf('23:59')).toBe(1439);
    for (const bad of ['2:30', '24:00', '02:60', '02:30:00', ' 02:30', '+1:30']) expect(minutesOf(bad)).toBeNull();
  });

  it('converts local times to UTC across midnight and the week', () => {
    // UTC+1 (Berlin in winter): 00:30 Monday local is 23:30 Sunday UTC.
    expect(toUtc('00:30', 1, at(-60))).toEqual({ time: '23:30', weekday: 0 });
    // UTC-5: 22:00 Saturday local is 03:00 Sunday UTC.
    expect(toUtc('22:00', 6, at(300))).toEqual({ time: '03:00', weekday: 0 });
    // UTC+5:30: 03:00 local is 21:30 the day before.
    expect(toUtc('03:00', 0, at(-330))).toEqual({ time: '21:30', weekday: 6 });
    expect(toUtc('25:00', 0, at(0))).toBeNull();
  });

  it('round-trips and describes in local time with the UTC time', () => {
    for (const offset of [-660, -330, -60, 0, 300, 600]) {
      const u = toUtc('00:15', 0, at(offset))!;
      expect(toLocal(u.time, u.weekday, at(offset))).toEqual({ time: '00:15', weekday: 0 });
    }
    expect(describeSchedule({ frequency: 'daily', weekday: 0, time: '02:30' }, at(-60))).toBe('Daily at 03:30 (02:30 UTC)');
    expect(describeSchedule({ frequency: 'weekly', weekday: 0, time: '23:30' }, at(-60))).toBe(
      'Weekly on Monday at 00:30 (Sunday 23:30 UTC)',
    );
  });
});
