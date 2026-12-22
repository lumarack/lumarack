// Search in a terminal (R0.10) through xterm's public buffer API: matches
// in logical lines, as the cell positions a selection takes.
import type { Rows } from './buffer';

export interface Match {
  row: number;
  col: number;
  /** In cells; may run onto the following wrapped rows. */
  length: number;
}

export const maxMatches = 1000;

/** The column where the row's first n characters end: a wide character takes two cells. */
function columnOf(row: NonNullable<ReturnType<Rows['getLine']>>, n: number, cols: number): number {
  let lo = 0;
  let hi = cols;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (row.translateToString(false, 0, mid).length >= n) hi = mid;
    else lo = mid + 1;
  }
  return lo;
}

/** Every match of query, without regard to case, top to bottom. */
export function searchRows(rows: Rows, query: string, cols: number): Match[] {
  const q = query.toLowerCase();
  const out: Match[] = [];
  if (!q) return out;
  for (let y = 0; y < rows.length && out.length < maxMatches; ) {
    // One logical line, and where each of its rows begins in it.
    const starts: number[] = [];
    let text = '';
    let next = y;
    do {
      starts.push(text.length);
      text += rows.getLine(next)?.translateToString(false) ?? '';
      next++;
    } while (next < rows.length && rows.getLine(next)?.isWrapped);
    const lower = text.toLowerCase();
    const cell = (at: number) => {
      let i = starts.length - 1;
      while (i > 0 && starts[i] > at) i--;
      return i * cols + columnOf(rows.getLine(y + i)!, at - starts[i], cols);
    };
    for (let at = lower.indexOf(q); at >= 0 && out.length < maxMatches; at = lower.indexOf(q, at + q.length)) {
      const from = cell(at);
      const to = cell(at + q.length);
      out.push({ row: y + Math.floor(from / cols), col: from % cols, length: Math.max(1, to - from) });
    }
    y = next;
  }
  return out;
}
