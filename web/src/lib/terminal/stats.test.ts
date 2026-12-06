import { describe, expect, it } from 'vitest';
import { barKey, defaultPrefs, loadPrefs, percent, rateText, savePrefs, sizeText, statsOf, uptimeText } from './stats';

const good = {
  type: 'stats',
  cpu: 25.5,
  mem_total: 8000,
  mem_used: 6000,
  swap_total: 0,
  swap_used: 0,
  disk_total: 1000,
  disk_used: 400,
  load: [0.25, 0.5, 1],
  uptime: 3600,
  rx: 1000,
  tx: 20,
};

describe('statsOf', () => {
  it('reads a sample of numbers', () => {
    expect(statsOf(good)).toEqual({
      sample: {
        cpu: 25.5,
        mem: { used: 6000, total: 8000 },
        swap: { used: 0, total: 0 },
        disk: { used: 400, total: 1000 },
        load: [0.25, 0.5, 1],
        uptime: 3600,
        rx: 1000,
        tx: 20,
      },
    });
  });

  it('turns hostile numbers into unavailable, never text', () => {
    // JSON.parse gives Infinity for 1e400; NaN can only come from a bug.
    const bad = JSON.parse(
      '{"type":"stats","cpu":1e400,"mem_total":-1,"mem_used":5,"swap_total":10,"swap_used":20,"disk_total":"1000",' +
        '"disk_used":1,"load":[1,2],"uptime":-5,"rx":"<img src=x>","tx":1e300}',
    );
    expect(statsOf({ ...bad, cpu: NaN })).toEqual({
      sample: { cpu: null, mem: null, swap: null, disk: null, load: null, uptime: null, rx: null, tx: null },
    });
    expect(statsOf({ ...good, cpu: 101 })).toMatchObject({ sample: { cpu: null } });
    expect(statsOf({ ...good, load: [1, 2, -3] })).toMatchObject({ sample: { load: null } });
    expect(statsOf({ ...good, load: { 0: 1, 1: 2, 2: 3, length: 3 } })).toMatchObject({ sample: { load: null } });
  });

  it('maps states, and unknown ones to unavailable', () => {
    expect(statsOf({ type: 'stats', state: 'unsupported' })).toEqual({ state: 'unsupported' });
    expect(statsOf({ type: 'stats', state: 'disabled' })).toEqual({ state: 'disabled' });
    expect(statsOf({ type: 'stats', state: '<script>' })).toEqual({ state: 'unavailable' });
    expect(statsOf({ type: 'stats', state: 7 })).toEqual({ state: 'unavailable' });
    expect(statsOf({ type: 'connected' })).toBeNull();
  });
});

describe('formatting', () => {
  it('writes sizes, rates, shares and uptimes', () => {
    expect(sizeText(512)).toBe('512 KiB');
    expect(sizeText(8_000_000)).toBe('7.6 GiB');
    expect(sizeText(2 ** 50)).toBe('1.0 EiB');
    expect(rateText(500)).toBe('500 B/s');
    expect(rateText(1_500_000)).toBe('1.4 MiB/s');
    expect(percent({ used: 400, total: 1000 })).toBe(40);
    expect(percent({ used: 0, total: 0 })).toBe(0);
    expect(uptimeText(300)).toBe('5 min');
    expect(uptimeText(4 * 3600 + 720)).toBe('4 h 12 min');
    expect(uptimeText(3 * 86400 + 4 * 3600)).toBe('3 d 4 h');
  });
});

describe('bar preferences', () => {
  const store = (init: Record<string, string> = {}) => {
    const m = new Map(Object.entries(init));
    return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), m };
  };

  it('defaults to on at the bottom and keeps a choice', () => {
    const s = store();
    expect(loadPrefs(s)).toEqual(defaultPrefs);
    savePrefs({ on: false, place: 'top' }, s);
    expect(s.m.get(barKey)).toBe('{"on":false,"place":"top"}');
    expect(loadPrefs(s)).toEqual({ on: false, place: 'top' });
  });

  it('survives missing, broken or throwing storage', () => {
    expect(loadPrefs(null)).toEqual(defaultPrefs);
    expect(loadPrefs(store({ [barKey]: '{not json' }))).toEqual(defaultPrefs);
    expect(loadPrefs(store({ [barKey]: '{"on":"yes","place":"left"}' }))).toEqual(defaultPrefs);
    const throwing = {
      getItem: () => {
        throw new Error('blocked');
      },
      setItem: () => {
        throw new Error('blocked');
      },
    };
    expect(loadPrefs(throwing)).toEqual(defaultPrefs);
    expect(() => savePrefs({ on: true, place: 'top' }, throwing)).not.toThrow();
  });
});
