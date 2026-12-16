// A line diff for two revisions of a runbook (T10.2c). Longest common
// subsequence over lines, bounded so a hostile 64 KiB text cannot stall the
// page: past the bound it reports the whole text as replaced.
export interface DiffLine {
  kind: 'same' | 'add' | 'del';
  text: string;
}

/** The product of line counts the diff will work through at most. */
const maxCells = 4_000_000;

export function diffLines(before: string, after: string): DiffLine[] {
  const a = before === '' ? [] : before.split('\n');
  const b = after === '' ? [] : after.split('\n');
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head++;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  const x = a.slice(head, a.length - tail);
  const y = b.slice(head, b.length - tail);
  const out: DiffLine[] = a.slice(0, head).map((text) => ({ kind: 'same', text }));
  if ((x.length + 1) * (y.length + 1) > maxCells) {
    out.push(...x.map((text): DiffLine => ({ kind: 'del', text })), ...y.map((text): DiffLine => ({ kind: 'add', text })));
  } else {
    const w = y.length + 1;
    const len = new Uint32Array((x.length + 1) * w);
    for (let i = x.length - 1; i >= 0; i--) {
      for (let j = y.length - 1; j >= 0; j--) {
        len[i * w + j] = x[i] === y[j] ? len[(i + 1) * w + j + 1] + 1 : Math.max(len[(i + 1) * w + j], len[i * w + j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    while (i < x.length && j < y.length) {
      if (x[i] === y[j]) out.push({ kind: 'same', text: x[i++] }), j++;
      else if (len[(i + 1) * w + j] >= len[i * w + j + 1]) out.push({ kind: 'del', text: x[i++] });
      else out.push({ kind: 'add', text: y[j++] });
    }
    while (i < x.length) out.push({ kind: 'del', text: x[i++] });
    while (j < y.length) out.push({ kind: 'add', text: y[j++] });
  }
  for (const text of a.slice(a.length - tail)) out.push({ kind: 'same', text });
  return out;
}
