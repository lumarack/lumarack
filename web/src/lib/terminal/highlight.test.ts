import { Terminal } from '@xterm/xterm';
import { describe, expect, it } from 'vitest';
import {
  attachHighlighter,
  builtinRules,
  maxDecorations,
  maxLineChars,
  maxMatchesPerLine,
  Matcher,
  termProblem,
  type HighlightPalette,
  type HighlightRule,
} from './highlight';
import { rulesOf, rulesProblem } from './highlight-rules.svelte';

const rule = (term: string, more: Partial<HighlightRule> = {}): HighlightRule => ({
  term,
  color: 'danger',
  wholeWord: false,
  caseSensitive: false,
  enabled: true,
  ...more,
});

const texts = (m: Matcher, s: string) => m.find(s).map((x) => s.slice(x.start, x.end));

describe('Matcher', () => {
  it('finds literal terms, case-insensitive unless asked', () => {
    const m = new Matcher([rule('error'), rule('Warn', { caseSensitive: true })]);
    expect(texts(m, 'ERROR: Warn warn Error')).toEqual(['ERROR', 'Warn', 'Error']);
  });

  it('keeps whole words whole', () => {
    const m = new Matcher([rule('fail', { wholeWord: true }), rule('[ERR]', { wholeWord: true })]);
    expect(texts(m, 'fail failed unfail fail: x[ERR]y _fail')).toEqual(['fail', 'fail', '[ERR]']);
    // Letters beyond ASCII count as word characters.
    expect(texts(m, 'éfail fail')).toEqual(['fail']);
  });

  it('treats regex syntax as text', () => {
    const m = new Matcher([rule('a.*b'), rule('(x+)+$')]);
    expect(texts(m, 'aXXb a.*b (x+)+$ xxxx')).toEqual(['a.*b', '(x+)+$']);
  });

  it('prefers the leftmost, then the longest match, and skips disabled rules', () => {
    const m = new Matcher([rule('err'), rule('error'), rule('or'), rule('denied', { enabled: false })]);
    expect(texts(m, 'error or denied')).toEqual(['error', 'or']);
  });

  it('keeps offsets for text that changes length when lower-cased', () => {
    // İ lower-cases to two code units; the matcher folds per unit.
    const m = new Matcher([rule('fail')]);
    const s = 'İİİ FAIL';
    expect(texts(m, s)).toEqual(['FAIL']);
  });

  it('scans only the first maxLineChars of a line', () => {
    const m = new Matcher([rule('needle')]);
    expect(m.find('x'.repeat(maxLineChars - 6) + 'needle')).toHaveLength(1);
    expect(m.find('x'.repeat(maxLineChars - 5) + 'needle')).toHaveLength(0);
  });

  it('stays linear on hostile input', () => {
    // Every term matches at nearly every position.
    const terms = Array.from({ length: 64 }, (_, i) => rule('a'.repeat(i + 1)));
    const m = new Matcher(terms);
    const time = (line: string) => {
      const t0 = performance.now();
      for (let i = 0; i < 5; i++) m.find(line);
      return performance.now() - t0;
    };
    // A ratio, not a time limit, so a slow machine does not fail it. The
    // long line has 8 times the characters and about 10 times the matches;
    // quadratic cost would give 64 or more. The fastest of several samples,
    // taken in turns, leaves out pauses from other load.
    const short = 'a'.repeat(maxLineChars / 8);
    const long = 'a'.repeat(maxLineChars);
    let fastShort = Infinity;
    let fastLong = Infinity;
    for (let i = 0; i < 7; i++) {
      fastShort = Math.min(fastShort, time(short));
      fastLong = Math.min(fastLong, time(long));
    }
    expect(fastLong / fastShort).toBeLessThan(30);
  });
});

describe('rules', () => {
  it('checks terms as the server does', () => {
    expect(termProblem('error')).toBe('');
    expect(termProblem('')).not.toBe('');
    expect(termProblem(' error')).not.toBe('');
    expect(termProblem('a\x1b[31m')).not.toBe('');
    expect(termProblem('a\u202eb')).not.toBe('');
    expect(termProblem('é'.repeat(64))).toBe('');
    expect(termProblem('é'.repeat(65))).not.toBe('');
    expect(rulesProblem([rule('x'), rule('x')])).not.toBe('');
    expect(rulesProblem(builtinRules)).toBe('');
  });

  it('drops malformed rules from the server', () => {
    expect(rulesOf({ saved: true })).toBeNull();
    expect(
      rulesOf({
        saved: true,
        rules: [rule('ok'), { ...rule('bad'), color: 'url(x)' }, { ...rule('a\nb') }, rule('ok'), 'x', { ...rule('y'), enabled: 'yes' }],
      }),
    ).toEqual({ saved: true, rules: [rule('ok'), { ...rule('y'), enabled: false }] });
  });
});

// The highlighter runs on a real xterm without a screen: the buffer, the
// markers and the decorations are xterm's own.
const palette: HighlightPalette = { danger: '#b91c1c', warning: '#946200', success: '#15803d', info: '#1d4ed8', accent: '#b45309' };

function setup(rules: readonly HighlightRule[] = builtinRules, cols = 80, rows = 10, scrollback = 100) {
  const term = new Terminal({ allowProposedApi: true, cols, rows, scrollback });
  const frames: (() => void)[] = [];
  const hl = attachHighlighter(term, { palette: () => palette, rules, schedule: (f) => frames.push(f) });
  const write = (s: string) => new Promise<void>((r) => term.write(s, r));
  /** Runs the queued frames, and the ones they queue. */
  const flush = (max = 100) => {
    for (let i = 0; i < max && frames.length; i++) frames.shift()!();
  };
  const decos = () => [...((term as unknown as { _core: { _decorationService: { decorations: Iterable<unknown> } } })._core._decorationService.decorations)];
  const text = () => {
    const b = term.buffer.active;
    const out: string[] = [];
    for (let i = 0; i < b.length; i++) out.push(b.getLine(i)!.translateToString(true));
    return out.join('\n').trimEnd();
  };
  return { term, hl, write, flush, frames, decos, text };
}

type Deco = { marker: { line: number }; options: { x?: number; width?: number; foregroundColor?: string } };

describe('attachHighlighter', () => {
  it('marks matches with foreground-only decorations', async () => {
    const t = setup();
    await t.write('ok\r\nconnect: Connection refused\r\n日本 error\r\n');
    t.flush();
    const d = t.decos() as Deco[];
    expect(d.map((x) => [x.marker.line, x.options.x, x.options.width, x.options.foregroundColor])).toEqual([
      [1, 20, 7, '#b91c1c'],
      // Wide characters take two cells each.
      [2, 5, 5, '#b91c1c'],
    ]);
    expect(Object.keys(d[0].options).sort()).toEqual(['foregroundColor', 'marker', 'width', 'x']);
  });

  it('never changes the output', async () => {
    const plain = setup([]);
    const lit = setup();
    const out = 'error warning\r\n\x1b[31mfailed\x1b[0m denied\r\nsuccess\r\n';
    await plain.write(out);
    await lit.write(out);
    lit.flush();
    expect(lit.decos().length).toBeGreaterThan(0);
    expect(lit.text()).toBe(plain.text());
    // Colours set by the output stay in the cells.
    expect(lit.term.buffer.active.getLine(1)!.getCell(0)!.getFgColor()).toBe(1);
  });

  it('marks a term wrapped across two rows on both', async () => {
    const t = setup([rule('needle')], 10, 5);
    await t.write('xxxxxxxneedle\r\n');
    t.flush();
    const d = t.decos() as Deco[];
    expect(d.map((x) => [x.marker.line, x.options.x, x.options.width])).toEqual([
      [0, 7, 3],
      [1, 0, 3],
    ]);
  });

  it('drops the marks of a row that becomes the continuation of the line above', async () => {
    const t = setup([rule('error')], 10, 5);
    await t.write('ab\r\nerror\r\n');
    t.flush();
    expect((t.decos() as Deco[]).map((d) => d.marker.line)).toEqual([1]);
    // Rewrite row 0 past the last column: autowrap makes row 1 its continuation.
    await t.write('\x1b[1;1H0123456789xyzzy');
    t.flush();
    expect(t.term.buffer.active.getLine(1)!.isWrapped).toBe(true);
    expect(t.decos()).toHaveLength(0);
    expect(t.hl.decorations).toBe(0);
  });

  it('marks a line again when it changes in place', async () => {
    const t = setup([rule('done', { color: 'success' })]);
    await t.write('working');
    t.flush();
    expect(t.decos()).toHaveLength(0);
    await t.write('\rdone   ');
    t.flush();
    expect(t.decos()).toHaveLength(1);
    await t.write('\rworking');
    t.flush();
    expect(t.decos()).toHaveLength(0);
  });

  it('disposes decorations on clear and when lines scroll off', async () => {
    const t = setup([rule('error')], 40, 5, 10);
    await t.write('error\r\n');
    t.flush();
    expect(t.hl.decorations).toBe(1);
    // Scrollback 10 + 5 rows: 20 more lines push the first one out.
    await t.write('x\r\n'.repeat(20));
    t.flush();
    expect(t.decos()).toHaveLength(0);
    expect(t.hl.decorations).toBe(0);
    await t.write('error\r\nerror\r\n');
    t.flush();
    expect(t.decos()).toHaveLength(2);
    t.term.clear();
    expect(t.decos()).toHaveLength(0);
    t.flush();
    expect(t.hl.decorations).toBe(0);
    t.term.reset();
    t.flush();
    expect(t.decos()).toHaveLength(0);
  });

  it('keeps at most maxDecorations, dropping the oldest lines first', async () => {
    const t = setup([rule('e')], 200, 10, 5000);
    // 100 marks per line (the per-line cap), 60 lines.
    await t.write(('e '.repeat(100) + '\r\n').repeat(60));
    t.flush();
    expect(t.hl.decorations).toBeLessThanOrEqual(maxDecorations);
    expect(t.hl.decorations).toBe(maxDecorations);
    const lines = new Set((t.decos() as Deco[]).map((d) => d.marker.line));
    expect(Math.min(...lines)).toBe(10);
    expect(Math.max(...lines)).toBe(59);
  });

  it('does not block on a hostile 1 MiB line, and carries work over to later frames', async () => {
    // No wall clock: the frame budget runs on a fake clock that moves 3 ms
    // per reading, so the check cannot depend on the speed of the machine.
    // What it proves is structural: the line is cut to maxLineChars before
    // any rule runs (so a rule cannot backtrack over a megabyte), a frame
    // stops at its budget, and the rest is carried to later frames.
    const terms = Array.from({ length: 64 }, (_, i) => rule('a'.repeat(i + 1), { wholeWord: false }));
    let clock = 0;
    const term = new Terminal({ allowProposedApi: true, cols: 200, rows: 50, scrollback: 5000 });
    const frames: (() => void)[] = [];
    attachHighlighter(term, {
      palette: () => palette,
      rules: terms,
      schedule: (f) => frames.push(f),
      now: () => (clock += 3),
    });
    await new Promise<void>((r) => term.write('a'.repeat(1 << 20) + '\r\n' + 'b\r\n'.repeat(3000), r));
    let ran = 0;
    for (; frames.length && ran < 10_000; ran++) {
      frames.shift()!();
      if (ran === 0) {
        // One frame cannot scan the 3000 short lines after the hostile one.
        expect(frames.length).toBeGreaterThan(0);
      }
    }
    expect(frames).toHaveLength(0);
    expect(ran).toBeGreaterThan(1);
    // Marks sit only inside the first maxLineChars of the hostile line, and
    // no more than maxMatchesPerLine of them.
    const decos = [...(term as unknown as { _core: { _decorationService: { decorations: Iterable<Deco> } } })._core._decorationService.decorations];
    expect(decos.length).toBeGreaterThan(0);
    expect(decos.length).toBeLessThanOrEqual(maxMatchesPerLine);
    for (const d of decos) expect((d.options.x ?? 0) + (d.options.width ?? 0)).toBeLessThanOrEqual(maxLineChars);
  });

  it('turns off and on per pane, and follows new rules', async () => {
    const t = setup();
    await t.write('error\r\n');
    t.flush();
    expect(t.decos()).toHaveLength(1);
    t.hl.setEnabled(false);
    expect(t.decos()).toHaveLength(0);
    await t.write('error\r\n');
    t.flush();
    expect(t.decos()).toHaveLength(0);
    t.hl.setEnabled(true);
    t.flush();
    expect(t.decos()).toHaveLength(2);
    t.hl.setRules([rule('error', { enabled: false })]);
    t.flush();
    expect(t.decos()).toHaveLength(0);
    t.hl.dispose();
  });

  it('leaves the alternate screen alone', async () => {
    const t = setup();
    await t.write('\x1b[?1049herror\r\n');
    t.flush();
    expect(t.decos()).toHaveLength(0);
    await t.write('\x1b[?1049lerror\r\n');
    t.flush();
    expect(t.decos()).toHaveLength(1);
  });

  it('skips a colour that is not #RRGGBB', async () => {
    const term = new Terminal({ allowProposedApi: true, cols: 40, rows: 5 });
    const frames: (() => void)[] = [];
    attachHighlighter(term, { palette: () => ({ ...palette, danger: 'red' }), schedule: (f) => frames.push(f) });
    await new Promise<void>((r) => term.write('error\r\n', r));
    while (frames.length) frames.shift()!();
    expect(term.markers.length).toBeLessThanOrEqual(2);
  });
});
