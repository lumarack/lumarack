// Reading xterm's screen through its public buffer API, as logical lines: a
// line the terminal wrapped onto several rows reads as one.
import type { ScreenRead } from '../macros/recorder.svelte';

/** The part of xterm's buffer this module reads. */
export interface Rows {
  readonly length: number;
  getLine(y: number):
    | { readonly isWrapped: boolean; translateToString(trimRight?: boolean, startColumn?: number, endColumn?: number): string }
    | undefined;
}

/** How many logical lines after a mark are read. */
const maxFollowing = 40;
/** A logical line is read at most this many rows. */
const maxRows = 100;

/** The first row of the logical line holding row y. */
function startOf(rows: Rows, y: number): number {
  let s = y;
  while (s > 0 && y - s < maxRows && rows.getLine(s)?.isWrapped) s--;
  return s;
}

/** The logical line from row y (column x) on, and the row after it. */
function lineFrom(rows: Rows, y: number, x = 0): [string, number] {
  let text = rows.getLine(y)?.translateToString(false, x) ?? '';
  let next = y + 1;
  while (next < rows.length && next - y < maxRows && rows.getLine(next)?.isWrapped) text += rows.getLine(next++)!.translateToString(false);
  return [text.trimEnd(), next];
}

/** What the screen shows around column x of row y. */
export function readAt(rows: Rows, y: number, x: number): ScreenRead | null {
  const row = rows.getLine(y);
  if (!row) return null;
  const start = startOf(rows, y);
  let before = '';
  for (let i = start; i < y; i++) before += rows.getLine(i)?.translateToString(false) ?? '';
  before += row.translateToString(false, 0, x);
  const previous = start > 0 ? lineFrom(rows, startOf(rows, start - 1))[0] : '';
  const [after, first] = lineFrom(rows, y, x);
  const following: string[] = [];
  for (let next = first; next < rows.length && following.length < maxFollowing; ) {
    const [text, after_] = lineFrom(rows, next);
    following.push(text);
    next = after_;
  }
  return { before, previous, after, following };
}
