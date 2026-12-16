import { describe, expect, it } from 'vitest';
import { diffLines } from './diff';

const show = (a: string, b: string) => diffLines(a, b).map((l) => (l.kind === 'add' ? '+' : l.kind === 'del' ? '-' : ' ') + l.text);

describe('diffLines', () => {
  it('marks added, removed and unchanged lines', () => {
    expect(show('a\nb\nc', 'a\nx\nc\nd')).toEqual([' a', '-b', '+x', ' c', '+d']);
  });
  it('reports no change for equal text and handles empty text', () => {
    expect(diffLines('a\nb', 'a\nb').every((l) => l.kind === 'same')).toBe(true);
    expect(show('', 'a')).toEqual(['+a']);
    expect(show('a', '')).toEqual(['-a']);
  });
  it('stays bounded on a large replaced text', () => {
    const a = Array.from({ length: 3000 }, (_, i) => `a${i}`).join('\n');
    const b = Array.from({ length: 3000 }, (_, i) => `b${i}`).join('\n');
    const out = diffLines(a, b);
    expect(out.filter((l) => l.kind === 'del')).toHaveLength(3000);
    expect(out.filter((l) => l.kind === 'add')).toHaveLength(3000);
  });
});
