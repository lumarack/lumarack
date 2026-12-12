// Keyword highlighting (T9.6). Terms are literal text, never regular
// expressions, matched in one Aho–Corasick pass over each line, so the
// cost is linear in the line whatever the terms are (T76). Matches are
// marked with xterm decorations that set only the foreground colour, from
// fixed design tokens: the output itself is never changed, so copy,
// search and recordings see the real text.
//
// Scanning is bounded: only lines written or changed since the last frame
// (the rows from where the cursor was to the end, and the screen, the
// only rows a remote can address), only the first maxLineChars of a line,
// at most maxRowsPerFrame rows and frameBudgetMs per animation frame; the
// rest waits for the next frame. At most maxDecorations live decorations
// per terminal; the oldest lines lose theirs first. The alternate screen
// (pagers, editors) is not scanned: xterm draws no decoration there.
import type { IBufferLine, IDecoration, IDisposable, IMarker, Terminal } from '@xterm/xterm';

/** The colours a rule may name: design tokens, mapped to the terminal theme by the caller. */
export const highlightColors = ['danger', 'warning', 'success', 'info', 'accent'] as const;
export type HighlightColor = (typeof highlightColors)[number];

export interface HighlightRule {
  term: string;
  color: HighlightColor;
  wholeWord: boolean;
  caseSensitive: boolean;
  enabled: boolean;
}

/** Bounds shared with the server (prefs.MaxHighlightRules, MaxHighlightTermRunes). */
export const maxRules = 64;
export const maxTermChars = 64;

/** Characters a term may not hold: controls, format, private-use, line and paragraph separators. */
const badTermChar = /[\p{Cc}\p{Cf}\p{Co}\p{Zl}\p{Zp}�]/u;

/** Why a term cannot be saved, or '' when it can (the server's own rule). */
export function termProblem(term: string): string {
  const n = [...term].length;
  if (n === 0) return 'Enter a term.';
  if (n > maxTermChars) return `Use at most ${maxTermChars} characters.`;
  if (term.trim() !== term) return 'Remove the spaces at the start and end.';
  if (badTermChar.test(term)) return 'Remove control and invisible characters.';
  return '';
}

/** The built-in rules: on until the user saves their own list. */
export const builtinRules: readonly HighlightRule[] = Object.freeze(
  (
    [
      ['error', 'danger'],
      ['failed', 'danger'],
      ['failure', 'danger'],
      ['fatal', 'danger'],
      ['denied', 'danger'],
      ['refused', 'danger'],
      ['critical', 'danger'],
      ['panic', 'danger'],
      ['warning', 'warning'],
      ['warn', 'warning'],
      ['timeout', 'warning'],
      ['success', 'success'],
      ['succeeded', 'success'],
    ] as const
  ).map(([term, color]) => Object.freeze({ term, color, wholeWord: true, caseSensitive: false, enabled: true })),
);

/** Bounds on scanning (T9.6 Decision 3). */
export const maxLineChars = 1000;
export const maxRowsPerFrame = 2000;
export const maxDecorations = 5000;
/** More than this many marks on one line are not drawn: a flood of one-letter matches cannot fill the cap in one line. */
export const maxMatchesPerLine = 100;
/** A frame stops scanning after this long, even below maxRowsPerFrame. */
export const frameBudgetMs = 8;

export interface Match {
  /** Code-unit offsets in the line's text, end exclusive. */
  start: number;
  end: number;
  /** The rule's index in the list given to the matcher. */
  rule: number;
}

// ---------------------------------------------------------------------------
// Matcher

const foldCache = new Map<number, number>();
/** Lower-cases one UTF-16 code unit, keeping the text's length (and so its offsets). */
function fold(c: number): number {
  if (c < 128) return c >= 65 && c <= 90 ? c + 32 : c;
  let f = foldCache.get(c);
  if (f === undefined) {
    const l = String.fromCharCode(c).toLowerCase();
    f = l.length === 1 ? l.charCodeAt(0) : c;
    foldCache.set(c, f);
  }
  return f;
}

const wordCache = new Map<number, boolean>();
const wordChar = /[\p{L}\p{N}\p{M}_]/u;
function isWord(c: number): boolean {
  if (c < 128) return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
  let w = wordCache.get(c);
  if (w === undefined) {
    w = wordChar.test(String.fromCharCode(c));
    wordCache.set(c, w);
  }
  return w;
}

/** An Aho–Corasick automaton over UTF-16 code units. */
class Automaton {
  private next: Map<number, number>[] = [new Map()];
  private fail: number[] = [0];
  /** The patterns that end at each state, its suffixes' included. */
  private out: number[][] = [[]];
  readonly size: number;

  constructor(patterns: { units: number[]; id: number }[]) {
    for (const p of patterns) {
      let s = 0;
      for (const c of p.units) {
        let t = this.next[s].get(c);
        if (t === undefined) {
          t = this.next.length;
          this.next.push(new Map());
          this.fail.push(0);
          this.out.push([]);
          this.next[s].set(c, t);
        }
        s = t;
      }
      this.out[s].push(p.id);
    }
    const queue: number[] = [];
    for (const t of this.next[0].values()) queue.push(t);
    for (let i = 0; i < queue.length; i++) {
      const s = queue[i];
      for (const [c, t] of this.next[s]) {
        let f = this.fail[s];
        while (f !== 0 && !this.next[f].has(c)) f = this.fail[f];
        const g = this.next[f].get(c);
        this.fail[t] = g !== undefined && g !== t ? g : 0;
        if (this.out[this.fail[t]].length) this.out[t] = this.out[t].concat(this.out[this.fail[t]]);
        queue.push(t);
      }
    }
    this.size = patterns.length;
  }

  /** Calls hit(end, id) for every pattern that ends before offset end. */
  run(units: ArrayLike<number>, n: number, hit: (end: number, id: number) => void) {
    let s = 0;
    for (let i = 0; i < n; i++) {
      const c = units[i];
      let t = this.next[s].get(c);
      while (t === undefined && s !== 0) {
        s = this.fail[s];
        t = this.next[s].get(c);
      }
      s = t ?? 0;
      const o = this.out[s];
      for (let k = 0; k < o.length; k++) hit(i + 1, o[k]);
    }
  }
}

/**
 * Finds the enabled rules' terms in a line: one pass for the
 * case-sensitive terms and one over the folded text for the others, both
 * linear in the line. Overlaps go to the leftmost, then the longest, then
 * the earlier rule.
 */
export class Matcher {
  private cs: Automaton;
  private ci: Automaton;
  private lens: number[] = [];
  private rules: HighlightRule[];
  private raw = new Uint16Array(maxLineChars);
  private low = new Uint16Array(maxLineChars);

  constructor(rules: readonly HighlightRule[]) {
    this.rules = rules.slice(0, maxRules);
    const cs: { units: number[]; id: number }[] = [];
    const ci: { units: number[]; id: number }[] = [];
    this.rules.forEach((r, id) => {
      this.lens.push(r.term.length);
      if (!r.enabled || termProblem(r.term)) return;
      const units: number[] = [];
      for (let i = 0; i < r.term.length; i++) units.push(r.caseSensitive ? r.term.charCodeAt(i) : fold(r.term.charCodeAt(i)));
      (r.caseSensitive ? cs : ci).push({ units, id });
    });
    this.cs = new Automaton(cs);
    this.ci = new Automaton(ci);
  }

  get empty(): boolean {
    return this.cs.size === 0 && this.ci.size === 0;
  }

  rule(i: number): HighlightRule {
    return this.rules[i];
  }

  /** The matches in the first maxLineChars of text, at most maxMatchesPerLine. */
  find(text: string): Match[] {
    const n = Math.min(text.length, maxLineChars);
    if (n === 0 || this.empty) return [];
    const raw = this.raw;
    for (let i = 0; i < n; i++) raw[i] = text.charCodeAt(i);
    const found: Match[] = [];
    const hit = (end: number, id: number) => {
      const start = end - this.lens[id];
      if (this.rules[id].wholeWord) {
        if (isWord(raw[start]) && start > 0 && isWord(raw[start - 1])) return;
        if (isWord(raw[end - 1]) && end < n && isWord(raw[end])) return;
      }
      found.push({ start, end, rule: id });
    };
    if (this.cs.size) this.cs.run(raw, n, hit);
    if (this.ci.size) {
      const low = this.low;
      for (let i = 0; i < n; i++) low[i] = fold(raw[i]);
      this.ci.run(low, n, hit);
    }
    if (found.length === 0) return found;
    found.sort((a, b) => a.start - b.start || b.end - a.end || a.rule - b.rule);
    const out: Match[] = [];
    let at = 0;
    for (const m of found) {
      if (m.start < at) continue;
      out.push(m);
      at = m.end;
      if (out.length >= maxMatchesPerLine) break;
    }
    return out;
  }
}

// ---------------------------------------------------------------------------
// Decorations

/** The theme colour of each token, as #RRGGBB (the only form xterm takes). */
export type HighlightPalette = Record<HighlightColor, string>;

export interface Highlighter {
  setRules(rules: readonly HighlightRule[]): void;
  /** Turns highlighting on or off in this terminal only. */
  setEnabled(on: boolean): void;
  readonly enabled: boolean;
  /** Draws every mark again, for a new theme. */
  refresh(): void;
  /** Live decorations, for tests. */
  readonly decorations: number;
  dispose(): void;
}

export interface HighlighterOptions {
  palette: () => HighlightPalette;
  rules?: readonly HighlightRule[];
  /** Runs f on the next frame; requestAnimationFrame by default. */
  schedule?: (f: () => void) => void;
  now?: () => number;
}

/** One logical line's marks. */
interface LineMarks {
  marker: IMarker;
  /** Markers of the line's later rows, owned with it. */
  rows: IMarker[];
  decos: IDecoration[];
  hash: number;
}

const hexColor = /^#[0-9a-fA-F]{6}$/;

function fnv(s: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
  return h >>> 0;
}

/** Text of a logical line and, for each code unit, its row (from the first) and cell. */
interface LineText {
  text: string;
  row: number[];
  col: number[];
  width: number[];
  /** The row after the logical line. */
  next: number;
}

const printableAscii = /^[\x20-\x7e]*$/;

/** Attaches highlighting to a terminal; only decorations, never a write. */
export function attachHighlighter(term: Terminal, opts: HighlighterOptions): Highlighter {
  const schedule =
    opts.schedule ??
    ((f: () => void) => {
      if (typeof requestAnimationFrame === 'function') requestAnimationFrame(() => f());
      else setTimeout(f, 16);
    });
  const now = opts.now ?? (() => performance.now());
  let matcher = new Matcher(opts.rules ?? builtinRules);
  let enabled = true;
  let disposed = false;
  let scheduled = false;
  /** Writes since the last frame. */
  let dirty = true;
  /** Where the cursor was at the last frame: later writes start there. */
  let cursorMark: IMarker | null = null;
  /** The next row to scan, when a frame ran out of budget. */
  let resume: IMarker | null = null;
  /** Lines with marks, in buffer order. */
  let lines: LineMarks[] = [];
  let live = 0;
  let compactNeeded = false;
  let palette: HighlightPalette | null = null;
  const cell = term.buffer.active.getNullCell();

  const buf = () => term.buffer.active;
  const alt = () => buf().type === 'alternate';

  function markerAt(line: number): IMarker | undefined {
    const b = buf();
    try {
      return term.registerMarker(line - (b.baseY + b.cursorY));
    } catch {
      return undefined;
    }
  }

  function dropLine(l: LineMarks) {
    live -= l.decos.length;
    for (const d of l.decos) d.dispose();
    for (const m of l.rows) m.dispose();
    l.decos = [];
    l.rows = [];
    l.marker.dispose();
  }

  function clearAll() {
    const old = lines;
    lines = [];
    for (const l of old) {
      for (const d of l.decos) d.dispose();
      for (const m of l.rows) m.dispose();
      l.marker.dispose();
    }
    live = 0;
  }

  function compact() {
    if (!compactNeeded) return;
    compactNeeded = false;
    lines = lines.filter((l) => {
      if (!l.marker.isDisposed) return true;
      dropLine(l);
      return false;
    });
  }

  /** The index of the first line at or after row. */
  function lowerBound(row: number): number {
    let lo = 0;
    let hi = lines.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (lines[mid].marker.line < row) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  }

  function setResume(row: number | null) {
    resume?.dispose();
    resume = row === null ? null : (markerAt(row) ?? null);
  }

  function wake() {
    if (scheduled || disposed || !enabled) return;
    scheduled = true;
    schedule(frame);
  }

  /** The row that starts the logical line holding row, or -1 past maxLineChars of it. */
  function logicalStart(row: number): number {
    const b = buf();
    const back = Math.ceil(maxLineChars / Math.max(1, term.cols)) + 1;
    let r = row;
    for (let i = 0; i <= back; i++) {
      if (r <= 0 || !b.getLine(r)?.isWrapped) return Math.max(r, 0);
      r--;
    }
    return -1;
  }

  /** The next row that starts a logical line, from row on. */
  function nextStart(row: number): number {
    const b = buf();
    let r = row;
    while (r < b.length && b.getLine(r)?.isWrapped) r++;
    return r;
  }

  function readLine(start: number): LineText {
    const b = buf();
    const out: LineText = { text: '', row: [], col: [], width: [], next: start + 1 };
    let text = '';
    let r = start;
    for (; r < b.length; r++) {
      const line: IBufferLine | undefined = b.getLine(r);
      if (!line || (r > start && !line.isWrapped)) break;
      const room = maxLineChars - text.length;
      if (room <= 0) continue;
      const rel = r - start;
      const cols = Math.min(line.length, room);
      const s = line.translateToString(false, 0, cols);
      if (s.length === cols && printableAscii.test(s)) {
        for (let x = 0; x < cols; x++) {
          out.row.push(rel);
          out.col.push(x);
          out.width.push(1);
        }
        text += s;
        continue;
      }
      for (let x = 0; x < line.length && text.length < maxLineChars; x++) {
        const c = line.getCell(x, cell);
        if (!c) break;
        const w = c.getWidth();
        if (w === 0) continue;
        const chars = c.getChars() || ' ';
        for (let k = 0; k < chars.length; k++) {
          out.row.push(rel);
          out.col.push(x);
          out.width.push(w);
        }
        text += chars;
      }
    }
    out.text = text.slice(0, maxLineChars);
    out.next = r;
    return out;
  }

  function colours(): HighlightPalette {
    palette ??= opts.palette();
    return palette;
  }

  /** Scans the logical line starting at row; returns the row after it. */
  function scanLine(start: number): number {
    const t = readLine(start);
    const matches = matcher.find(t.text);
    const hash = fnv(t.text);
    const i = lowerBound(start);
    const old = i < lines.length && lines[i].marker.line === start ? lines[i] : null;
    // Unchanged when the text is the same and no other line's marks sit in
    // its rows (a row that became a continuation keeps its old marks).
    const after = i + (old ? 1 : 0);
    const stale = after < lines.length && lines[after].marker.line < t.next;
    if (old && !stale && old.hash === hash && t.next - start === old.rows.length + 1) return t.next;
    let j = i;
    while (j < lines.length && lines[j].marker.line < t.next) dropLine(lines[j++]);
    lines.splice(i, j - i);
    if (matches.length === 0) return t.next;
    const marker = markerAt(start);
    if (!marker) return t.next;
    const l: LineMarks = { marker, rows: [], decos: [], hash };
    const rowMarkers: IMarker[] = [marker];
    const pal = colours();
    for (const m of matches) {
      const fg = pal[matcher.rule(m.rule).color];
      if (!hexColor.test(fg)) continue;
      // One decoration per row the match covers.
      let k = m.start;
      while (k < m.end) {
        const row = t.row[k];
        const x = t.col[k];
        let j = k;
        while (j + 1 < m.end && t.row[j + 1] === row) j++;
        const width = t.col[j] + t.width[j] - x;
        k = j + 1;
        let rm = rowMarkers[row];
        if (!rm) {
          const made = markerAt(start + row);
          if (!made) continue;
          rm = rowMarkers[row] = made;
          l.rows.push(made);
        }
        const d = term.registerDecoration({ marker: rm, x, width, foregroundColor: fg });
        if (d) l.decos.push(d);
      }
    }
    if (l.decos.length === 0) {
      dropLine(l);
      return t.next;
    }
    marker.onDispose(() => (compactNeeded = true));
    lines.splice(lowerBound(start), 0, l);
    live += l.decos.length;
    while (live > maxDecorations && lines.length) dropLine(lines.shift()!);
    return t.next;
  }

  function frame() {
    scheduled = false;
    if (disposed || !enabled || alt()) return;
    compact();
    const b = buf();
    if (dirty) {
      dirty = false;
      let from = b.baseY;
      // No mark yet (the first frame) or one that scrolled off: everything is new.
      from = !cursorMark || cursorMark.isDisposed ? 0 : Math.min(from, cursorMark.line);
      if (resume) from = resume.isDisposed ? 0 : Math.min(from, resume.line);
      setResume(from);
      cursorMark?.dispose();
      cursorMark = markerAt(b.baseY + b.cursorY) ?? null;
    }
    if (!resume) return;
    let row = resume.isDisposed ? 0 : resume.line;
    const s = logicalStart(row);
    row = s < 0 ? nextStart(row) : s;
    const t0 = now();
    let rows = 0;
    while (row < b.length && rows < maxRowsPerFrame) {
      if (rows > 0 && now() - t0 > frameBudgetMs) break;
      const next = scanLine(row);
      rows += Math.max(1, next - row);
      row = next;
    }
    if (row >= b.length) setResume(null);
    else {
      setResume(row);
      wake();
    }
  }

  /** Drops every mark and scans the whole buffer again. */
  function rescanAll() {
    clearAll();
    palette = null;
    dirty = false;
    cursorMark?.dispose();
    cursorMark = null;
    if (!alt()) {
      const b = buf();
      cursorMark = markerAt(b.baseY + b.cursorY) ?? null;
      setResume(0);
    }
    wake();
  }

  const subs: IDisposable[] = [
    term.onWriteParsed(() => {
      dirty = true;
      wake();
    }),
    // A reflow moves text between rows.
    term.onResize(() => rescanAll()),
    // Back from the alternate screen: the normal screen is as it was, but
    // look again in case it was cleared.
    term.buffer.onBufferChange(() => {
      dirty = true;
      wake();
    }),
  ];

  wake();

  return {
    setRules(rules) {
      matcher = new Matcher(rules);
      rescanAll();
    },
    setEnabled(on) {
      if (on === enabled) return;
      enabled = on;
      if (on) rescanAll();
      else clearAll();
    },
    get enabled() {
      return enabled;
    },
    refresh() {
      if (enabled) rescanAll();
    },
    get decorations() {
      compact();
      return live;
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      for (const s of subs) s.dispose();
      clearAll();
      cursorMark?.dispose();
      resume?.dispose();
    },
  };
}
