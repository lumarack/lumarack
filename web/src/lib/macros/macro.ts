// Macros and snippets (T9.5): the rules the server checks, placeholder
// parsing, expansion, the change diff and shortcuts. Expansion happens
// here, in the client: values are inserted literally, without shell
// quoting, and the final text is what is shown, sent and audited (T75).
import { isUnsafe } from '../redfish/api';

/** Bounds, as internal/core/macro checks them. */
export const maxNameChars = 64;
export const maxBodyBytes = 4096;
export const maxLines = 20;
export const maxParams = 8;
export const maxChoices = 32;
export const maxValueChars = 256;
export const maxDescriptionChars = 128;
export const maxPinned = 24;

export type Scope = 'personal' | 'shared';

export interface Param {
  name: string;
  default: string;
  choices: string[];
  description: string;
}

export interface Macro {
  id: string;
  scope: Scope;
  name: string;
  body: string;
  params: Param[];
  /** A personal macro's own shortcut; '' for none or a shared macro. */
  shortcut: string;
  revision: number;
  updatedByName: string;
  updatedAt: string;
}

export interface Revision {
  revision: number;
  name: string;
  body: string;
  updatedByName: string;
  updatedAt: string;
}

/** Anything shaped like a placeholder; {{.Names}} and {{ json . }} are plain text. */
const placeholderPattern = /\{\{([a-z][a-z0-9_]*)\}\}/g;
export const paramNamePattern = /^[a-z][a-z0-9_]{0,31}$/;
const forbiddenPattern = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
const forbiddenBodyPattern = /[\p{Cf}\p{Zl}\p{Zp}\x00-\x09\x0b-\x1f\x7f-\x9f]/u;

const bytes = (s: string) => new TextEncoder().encode(s).length;
const chars = (s: string) => [...s].length;

/** The parameter names the body uses, each once, in order; null if one is too long. */
export function placeholders(body: string): string[] | null {
  const out: string[] = [];
  for (const m of body.matchAll(placeholderPattern)) {
    if (!paramNamePattern.test(m[1])) return null;
    if (!out.includes(m[1])) out.push(m[1]);
  }
  return out;
}

/** Why a name cannot be saved, or ''. */
export function nameProblem(name: string): string {
  if (name === '' || name.trim() !== name) return 'Give the macro a name without spaces around it.';
  if (chars(name) > maxNameChars) return `A name is ${maxNameChars} characters at most.`;
  if (forbiddenPattern.test(name)) return 'A name cannot hold control or invisible characters.';
  return '';
}

/** Why a body cannot be saved, or ''. */
export function bodyProblem(body: string): string {
  if (body.trim() === '') return 'Write the command first.';
  if (bytes(body) > maxBodyBytes) return `A body is ${maxBodyBytes} bytes at most.`;
  if (body.endsWith('\n')) return 'Remove the empty line at the end.';
  if (body.split('\n').length > maxLines) return `A body is ${maxLines} lines at most.`;
  if (body.includes('\r')) return 'A body cannot hold a carriage return.';
  if (body.includes('\t')) return 'A body cannot hold a tab: in a shell, a tab completes.';
  if (forbiddenBodyPattern.test(body)) return 'A body cannot hold control or invisible characters (such as ESC, zero-width or bidirectional ones).';
  const used = placeholders(body);
  if (used === null) return 'A parameter name is 32 characters at most.';
  if (used.length > maxParams) return `A macro has ${maxParams} parameters at most.`;
  return '';
}

/** Why a value cannot be used, or ''. One line, no control characters, at most 256 characters. */
export function valueProblem(v: string): string {
  if (/[\r\n]/.test(v)) return 'A value is one line: it cannot hold a line break.';
  if (chars(v) > maxValueChars) return `A value is ${maxValueChars} characters at most.`;
  if (forbiddenPattern.test(v)) return 'A value cannot hold control or invisible characters.';
  return '';
}

/** Why a parameter's settings cannot be saved, or ''. */
export function paramProblem(p: Param): string {
  if (!paramNamePattern.test(p.name)) return `${p.name}: not a valid parameter name.`;
  const v = valueProblem(p.default);
  if (v) return `${p.name}, default: ${v}`;
  if (p.choices.length > maxChoices) return `${p.name}: ${maxChoices} choices at most.`;
  for (const c of p.choices) {
    const cp = valueProblem(c);
    if (cp) return `${p.name}, choice: ${cp}`;
  }
  if (new Set(p.choices).size !== p.choices.length) return `${p.name}: a choice is listed twice.`;
  if (p.choices.length > 0 && p.default !== '' && !p.choices.includes(p.default)) return `${p.name}: the default must be one of the choices.`;
  if (chars(p.description) > maxDescriptionChars || forbiddenPattern.test(p.description))
    return `${p.name}: a description is one line of ${maxDescriptionChars} characters at most.`;
  return '';
}

/**
 * The parameters for a body, in the body's order: kept from known by name,
 * new ones empty. Parameters the body no longer uses are dropped.
 */
export function paramsFor(body: string, known: Param[]): Param[] {
  return (placeholders(body) ?? []).slice(0, maxParams).map((name) => known.find((p) => p.name === name) ?? { name, default: '', choices: [], description: '' });
}

/** The body with each {{name}} replaced literally by its value, in one pass. */
export function expand(body: string, values: Record<string, string>): string {
  return body.replace(placeholderPattern, (whole, name: string) => (Object.hasOwn(values, name) ? values[name] : whole));
}

/** A snippet is a macro without parameters. */
export const isSnippet = (m: Macro) => m.params.length === 0;

/** The text's lines. */
export const linesOf = (text: string) => text.split('\n');

/**
 * Whether a body looks like it holds a password (Decision 6): a warning,
 * never a block. Macros are not a secret store.
 */
export function looksSecret(body: string): boolean {
  return (
    /\b(pass(word|wd)?|pwd|secret|token|api[_-]?key)\s*[=:]\s*\S/i.test(body) ||
    /(^|\s)-p(?!(rint|erm|rune|ath|ort|id|arents|reserve|retty)\b)[^\s-]\S*/.test(body) ||
    /--pass(word)?[= ]\S/i.test(body) ||
    /\bsshpass\b/.test(body) ||
    /:\/\/[^/\s:@]+:[^/\s@]+@/.test(body)
  );
}

export interface DiffLine {
  kind: 'same' | 'add' | 'del';
  text: string;
}

/** A line diff of two bodies (at most 20 lines each): what was removed, kept and added. */
export function diffLines(before: string, after: string): DiffLine[] {
  const a = linesOf(before);
  const b = linesOf(after);
  // Longest common subsequence; the bodies are short.
  const lcs: number[][] = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
  for (let i = a.length - 1; i >= 0; i--)
    for (let j = b.length - 1; j >= 0; j--) lcs[i][j] = a[i] === b[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      out.push({ kind: 'same', text: a[i] });
      i++;
      j++;
    } else if (lcs[i + 1][j] >= lcs[i][j + 1]) out.push({ kind: 'del', text: a[i++] });
    else out.push({ kind: 'add', text: b[j++] });
  }
  while (i < a.length) out.push({ kind: 'del', text: a[i++] });
  while (j < b.length) out.push({ kind: 'add', text: b[j++] });
  return out;
}

/** A shortcut is Ctrl+Alt and one letter or digit (Decision 7). */
export const shortcutPattern = /^Ctrl\+Alt\+[A-Z0-9]$/;

/**
 * Keys a shortcut may not take: the desktop's own Ctrl+Alt+T (terminal),
 * L (lock), D (desktop) and Delete. The app's own shortcuts are Alt+Shift
 * and Ctrl+K, which never clash with Ctrl+Alt.
 */
export const reservedShortcuts = ['Ctrl+Alt+T', 'Ctrl+Alt+L', 'Ctrl+Alt+D'];

/** Why a shortcut cannot be used, or ''. '' is no shortcut. */
export function shortcutProblem(s: string): string {
  if (s === '') return '';
  if (!shortcutPattern.test(s)) return 'A shortcut is Ctrl+Alt and one letter or digit.';
  if (reservedShortcuts.includes(s)) return `${s} belongs to the desktop. Choose another key.`;
  return '';
}

/**
 * The shortcut a key event is, or null. AltGr, which some layouts report
 * as Ctrl+Alt (AltGr+Q types @ on a Turkish or German keyboard), is never
 * a shortcut: the key must type its own letter or digit.
 */
export function shortcutOf(e: KeyboardEvent): string | null {
  if (!e.ctrlKey || !e.altKey || e.shiftKey || e.metaKey) return null;
  if (e.getModifierState?.('AltGraph')) return null;
  const m = /^(?:Key([A-Z])|Digit([0-9]))$/.exec(e.code);
  if (!m) return null;
  const key = m[1] ?? m[2];
  // Dead, Unidentified or Process keys (AltGr dead keys) are no shortcut either.
  if (e.key.length !== 1 || e.key.toUpperCase() !== key) return null;
  const s = `Ctrl+Alt+${key}`;
  return reservedShortcuts.includes(s) ? null : s;
}

/** Text safe to show: unsafe characters written as escapes is runs/text's job; this only checks. */
export const hasUnsafe = (s: string) => [...s].some((ch) => ch !== '\n' && isUnsafe(ch));
