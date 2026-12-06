import { describe, expect, it } from 'vitest';
import { advance, clockText, maxCastBytes, parseCast } from './cast';

const header = '{"version":2,"width":80,"height":24,"timestamp":1,"env":{"TERM":"xterm-256color"}}';
const cast = (...lines: string[]) => [header, ...lines].join('\n') + '\n';

describe('parseCast', () => {
  it('reads output and resizes and caps idle gaps at 2 s', () => {
    const c = parseCast(cast('[0.5, "o", "a<b>"]', '[10.5, "o", "b"]', '[11, "r", "100x30"]', '[11.25, "o", "c"]'));
    expect(c).not.toBeNull();
    expect(c!.cols).toBe(80);
    expect(c!.events).toEqual([
      { at: 0.5, kind: 'o', data: 'a<b>' },
      { at: 2.5, kind: 'o', data: 'b' },
      { at: 3, kind: 'r', cols: 100, rows: 30 },
      { at: 3.25, kind: 'o', data: 'c' },
    ]);
    expect(c!.duration).toBe(3.25);
  });

  it('refuses anything else', () => {
    for (const text of [
      '',
      'not json',
      '{"version":1,"width":80,"height":24}',
      '{"version":2,"width":0,"height":24}',
      '{"version":2,"width":80,"height":201}',
      '[2]',
      cast('[0, "i", "typed"]'),
      cast('[0, "o"]'),
      cast('[0, "o", 5]'),
      cast('["0", "o", "x"]'),
      cast('[-1, "o", "x"]'),
      cast('[0, "r", "999x999"]'),
      cast('[0, "r", "80 x 24"]'),
      cast('{"x":1}'),
      cast('[0, "o", "x"'),
      'x'.repeat(maxCastBytes + 1),
    ]) {
      expect(parseCast(text), text.slice(0, 40)).toBeNull();
    }
  });

  it('never lets time run backwards', () => {
    const c = parseCast(cast('[5, "o", "a"]', '[1, "o", "b"]', '[6, "o", "c"]'))!;
    expect(c.events.map((e) => e.at)).toEqual([2, 2, 3]);
  });
});

describe('advance', () => {
  it('merges output between resizes up to the position', () => {
    const c = parseCast(cast('[0.1, "o", "a"]', '[0.2, "o", "b"]', '[0.3, "r", "90x20"]', '[0.4, "o", "c"]', '[5, "o", "late"]'))!;
    expect(advance(c, 0, 0.4)).toEqual({ next: 4, steps: [{ data: 'ab' }, { cols: 90, rows: 20 }, { data: 'c' }] });
    expect(advance(c, 4, 0.5)).toEqual({ next: 4, steps: [] });
    expect(advance(c, 4, 10)).toEqual({ next: 5, steps: [{ data: 'late' }] });
  });
});

describe('clockText', () => {
  it('formats durations', () => {
    expect(clockText(0)).toBe('0:00');
    expect(clockText(65.9)).toBe('1:05');
    expect(clockText(3725)).toBe('1:02:05');
  });
});
