// Links in terminal output (R0.10, T100). Output is hostile: only http and
// https count, nothing opens without the user's Ctrl or Cmd click and a
// dialog that shows the real address.
import type { Rows } from './buffer';

export const maxLinkLength = 2048;

export interface Link {
  /** The address as it would open, in ASCII. */
  href: string;
  /** As the output wrote it. */
  written: string;
  /** Why it is not opened, or ''. */
  refused: string;
}

/** The link if it is one at all (http or https); null otherwise. */
export function checkLink(written: string): Link | null {
  if (written.length > maxLinkLength) return null;
  let url: URL;
  try {
    url = new URL(written);
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  const refused =
    url.username || url.password
      ? 'This address holds a user name, which can disguise where it goes. It is not opened.'
      : !/^[\x21-\x7e]+$/.test(url.href) || url.href.length > maxLinkLength
        ? 'This address cannot be opened safely.'
        : '';
  return { href: url.href, written, refused };
}

const urls = /https?:\/\/[^\s<>"'`]+/gi;
const trailing = '.,;:!?)]}';

/** Cuts the punctuation after an address: a loop, since a pattern backtracks on hostile output. */
function trimEnd(url: string): string {
  let n = url.length;
  while (n > 0 && trailing.includes(url[n - 1])) n--;
  return url.slice(0, n);
}

export interface FoundLink {
  url: string;
  /** 1-based cells, inclusive, as xterm's link provider takes them. */
  start: { x: number; y: number };
  end: { x: number; y: number };
}

/** The links of the logical line that holds row y (0-based). Cells are counted as characters. */
export function linksAt(rows: Rows, y: number, cols: number): FoundLink[] {
  let first = y;
  while (first > 0 && y - first < 50 && rows.getLine(first)?.isWrapped) first--;
  let text = '';
  for (let r = first; r < rows.length && (r === first || rows.getLine(r)?.isWrapped) && r - first < 100; r++)
    text += rows.getLine(r)?.translateToString(false) ?? '';
  const at = (i: number) => ({ x: (i % cols) + 1, y: first + Math.floor(i / cols) + 1 });
  return [...text.matchAll(urls)].filter((m) => m[0].length <= maxLinkLength * 2).map((m) => {
    const url = trimEnd(m[0]);
    return { url, start: at(m.index), end: at(m.index + url.length - 1) };
  });
}
