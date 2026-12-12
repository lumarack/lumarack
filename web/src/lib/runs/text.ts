// Text helpers for Run Command (T9.3c). Output and commands are hostile
// text (T21, T66): they are shown as text nodes only, with every control,
// format and invisible character written as an escape such as \x1b or
// \u{202e}, so that ANSI sequences, bidirectional overrides and zero-width
// characters cannot restyle, reorder or hide what a host printed.
import { isUnsafe } from '../redfish/api';

/** Writes one character as a visible escape. */
function escapeOf(ch: string): string {
  const cp = ch.codePointAt(0)!;
  if (ch === '\r') return '\\r';
  if (cp < 0x100) return `\\x${cp.toString(16).padStart(2, '0')}`;
  return `\\u{${cp.toString(16)}}`;
}

/**
 * The text with every unsafe character escaped. Newlines and tabs stay; a
 * CR before a newline is dropped (CRLF output reads as lines), and any
 * other CR is escaped, so it cannot hide the start of a line.
 */
export function escapeControls(text: string): string {
  let out = '';
  const chars = [...text];
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    if (ch === '\n' || ch === '\t') out += ch;
    else if (ch === '\r' && chars[i + 1] === '\n') continue;
    else if (isUnsafe(ch)) out += escapeOf(ch);
    else out += ch;
  }
  return out;
}

/**
 * The hidden or control characters in a command (newlines and tabs aside),
 * each written as its escape once, so the user sees what the editor hides
 * (bidi overrides, zero-width characters: review M1).
 */
export function hiddenChars(text: string): string[] {
  const out = new Set<string>();
  for (const ch of text) if (ch !== '\n' && ch !== '\t' && isUnsafe(ch)) out.add(escapeOf(ch));
  return [...out];
}

/** Characters one grid line keeps at most. */
export const maxLineChars = 160;

/** The first n lines of text, escaped, each cut to maxLineChars. */
export function firstLines(text: string, n = 3): string[] {
  const lines = escapeControls(text).split('\n');
  while (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
  return lines.slice(0, n).map((l) => ([...l].length > maxLineChars ? `${[...l].slice(0, maxLineChars).join('')}…` : l));
}

/** The command's size as the server counts it: UTF-8 bytes. */
export function byteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

export function lineCount(text: string): number {
  return text === '' ? 0 : text.split('\n').length;
}

/**
 * The destructive patterns, as the server has them (T9.3 Decision 3,
 * internal/core/fleet/preview.go). They decide the highlight only: the
 * server decides whether a run needs the second confirmation.
 */
export const destructivePatterns: readonly RegExp[] = [
  /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|-r\s+-f|-f\s+-r|--recursive)/gi,
  /\bmkfs/gi,
  /(^|[^a-z0-9_.-])dd\s/gi,
  /\b(shutdown|reboot|halt|poweroff)\b/gi,
  /\b(drop|truncate)\s/gi,
  /:\s*\(\s*\)\s*\{/g,
  />\s*\/dev\/(sd|nvme|vd|hd|xvd)/gi,
];

export interface Segment {
  text: string;
  /** Part of a destructive match. */
  hit: boolean;
}

/** Splits one line into plain and destructive parts, for the highlight. */
export function highlight(line: string): Segment[] {
  const marks = new Array<boolean>(line.length).fill(false);
  for (const re of destructivePatterns) {
    re.lastIndex = 0;
    for (const m of line.matchAll(re)) {
      // The dd pattern's leading character is context, not the match.
      const lead = m[1] !== undefined && re.source.startsWith('(^|') ? m[1].length : 0;
      for (let i = m.index + lead; i < m.index + m[0].length; i++) marks[i] = true;
    }
  }
  const out: Segment[] = [];
  for (let i = 0; i < line.length; i++) {
    const last = out[out.length - 1];
    if (last && last.hit === marks[i]) last.text += line[i];
    else out.push({ text: line[i], hit: marks[i] });
  }
  return out;
}

/** The lines of a command that match a destructive pattern, numbered from 1. */
export function destructiveLines(command: string): { line: number; segments: Segment[] }[] {
  return command
    .split('\n')
    .map((l, i) => ({ line: i + 1, segments: highlight(escapeControls(l)) }))
    .filter((l) => l.segments.some((s) => s.hit));
}
