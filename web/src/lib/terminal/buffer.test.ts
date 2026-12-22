import { describe, expect, it } from 'vitest';
import { readAt, type Rows } from './buffer';

const rows = (lines: [string, boolean?][]): Rows => ({
  length: lines.length,
  getLine: (y) =>
    lines[y] && {
      isWrapped: !!lines[y][1],
      translateToString: (trim?: boolean, start = 0, end?: number) => {
        const s = lines[y][0].slice(start, end);
        return trim ? s.trimEnd() : s;
      },
    },
});

describe('screen reading', () => {
  it('joins wrapped rows on both sides of the mark', () => {
    const screen = rows([['output'], ['$ echo aaaa'], ['bbbb   ', true], ['next'], ['line', true]]);
    expect(readAt(screen, 1, 2)).toEqual({ before: '$ ', previous: 'output', after: 'echo aaaabbbb', following: ['nextline'] });
    expect(readAt(screen, 2, 2)).toMatchObject({ before: '$ echo aaaabb', after: 'bb' });
    expect(readAt(screen, 9, 0)).toBeNull();
  });
});
