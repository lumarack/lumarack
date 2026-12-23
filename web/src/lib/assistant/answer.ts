// The assistant's answer is untrusted text from a model (T148). This module
// only reads it: it splits it at code fences, marks what cannot be seen and
// what looks risky, and builds what may be carried into an editor. Nothing
// here makes HTML, and nothing runs.
import { isUnsafe } from '../redfish/api';

export interface Block {
  kind: 'text' | 'code';
  /** As the model wrote it, without the fences and the fence's indentation. */
  text: string;
  /** False for a code block whose closing fence never came. */
  closed: boolean;
}

/** Splits an answer into plain text and fenced code blocks. */
export function parseAnswer(answer: string): Block[] {
  const out: Block[] = [];
  let lines: string[] = [];
  let fence: { indent: number; mark: string } | null = null;
  const flush = (kind: Block['kind'], closed: boolean) => {
    const text = lines.join('\n');
    lines = [];
    if (kind === 'code') out.push({ kind, text, closed });
    else if (text.trim() !== '') out.push({ kind, text: text.replace(/^\n+|\n+$/g, ''), closed });
  };
  // A CR before a LF is a line ending; any other CR stays and is marked.
  for (const line of answer.split(/\r?\n/)) {
    if (!fence) {
      const m = /^([ \t]*)(`{3,}|~{3,})([^`]*)$/.exec(line);
      if (m) {
        flush('text', true);
        fence = { indent: m[1].length, mark: m[2] };
      } else lines.push(line);
      continue;
    }
    const close = /^[ \t]*(`{3,}|~{3,})[ \t]*$/.exec(line);
    if (close && close[1][0] === fence.mark[0] && close[1].length >= fence.mark.length) {
      flush('code', true);
      fence = null;
      continue;
    }
    let cut = 0;
    while (cut < fence.indent && (line[cut] === ' ' || line[cut] === '\t')) cut++;
    lines.push(line.slice(cut));
  }
  flush(fence ? 'code' : 'text', !fence);
  return out;
}

/** Spaces that look like an ordinary one, or like nothing, but are not. */
const oddSpace = /[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\u2800]/;

/** Whether ch is shown as its code point. In code, look-alike spaces are too. */
function hidden(ch: string, code: boolean): boolean {
  if (ch === '\n') return false;
  if (ch === '\t') return false;
  return isUnsafe(ch) || (code && oddSpace.test(ch));
}

const nameOf = (ch: string) => `⟨U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}⟩`;

export interface Segment {
  text: string;
  /** A character that cannot be seen, written as its code point. */
  marked: boolean;
}

/** The text with control, bidirectional and invisible characters made visible. */
export function visible(text: string, code = false): Segment[] {
  const out: Segment[] = [];
  let plain = '';
  for (const ch of text) {
    if (!hidden(ch, code)) {
      plain += ch;
      continue;
    }
    if (plain) out.push({ text: plain, marked: false });
    plain = '';
    out.push({ text: nameOf(ch), marked: true });
  }
  if (plain) out.push({ text: plain, marked: false });
  return out;
}

/**
 * Why a block's text cannot be copied or carried into an editor, or ''. A tab
 * is a control character: typed into a shell it completes.
 */
export function carryProblem(text: string): string {
  const found = new Set<string>();
  for (const ch of text) if (ch === '\t' || hidden(ch, true)) found.add(nameOf(ch));
  if (found.size === 0) return '';
  return `It holds control or invisible characters (${[...found].slice(0, 8).join(' ')}), so it cannot be copied or carried on.`;
}

/** A command position: the start of a line or after a shell operator, sudo and friends. */
const at = String.raw`(?:^|[;&|(\x60{]|\$\()\s*(?:(?:sudo|doas|nohup|time|env|xargs)\s+(?:-\S+\s+)*)*(?:\S*\/)?`;
const command = (rest: string) => new RegExp(at + rest, 'im');

const risks: readonly [RegExp, string][] = [
  [/\brm\b[^\n;&|]*\s(?:-[a-z]*r[a-z]*|--recursive)(?=\s|$)/im, 'deletes files and folders recursively (rm -r)'],
  [/\b(?:remove-item|ri)\b[^\n;|]*\s-rec|\b(?:del|rd|rmdir)\b[^\n&|]*\s\/s\b/i, 'deletes files and folders recursively'],
  [/\bfind\b[^\n;|]*\s-delete\b/i, 'deletes what it finds (find -delete)'],
  [command(String.raw`dd\s`), 'copies raw data and can overwrite a disk (dd)'],
  [/\b(?:mkfs|wipefs|mke2fs)\b|\b(?:format-volume|clear-disk|diskpart)\b|\bformat(?:\.com|\.exe)?\s+[a-z]:/i, 'formats or wipes a disk'],
  [/\b(?:fdisk|sfdisk|parted|sgdisk)\b(?![^\n]*\s(?:-l|--list|print)\b)/i, 'changes disk partitions'],
  [/>\s*\/dev\/(?:sd|nvme|vd|hd|xvd|mmcblk)|\bshred\b/i, 'overwrites a disk or a file'],
  [command(String.raw`(?:shutdown|reboot|halt|poweroff|stop-computer|restart-computer|init\s+[06])\b`), 'shuts down or reboots the host'],
  [/\bsystemctl\s+(?:-\S+\s+)*(?:reboot|poweroff|halt|kexec)\b/i, 'shuts down or reboots the host'],
  [/\b(?:ip6?tables)\b[^\n;&|]*\s(?:-[a-z]*F|--flush|-X)\b|\bnft\s+flush\b|\bufw\s+(?:disable|reset)\b/i, 'removes firewall rules'],
  [/\b(?:curl|wget|iwr|invoke-webrequest)\b[^\n]*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:\S*\/)?(?:(?:ba|z|da|k)?sh|python3?|perl|ruby|iex|invoke-expression)\b/i, 'runs a script downloaded from the network'],
  [/\b(?:ba|z|da|k)?sh\b[^\n]*<\(\s*(?:curl|wget)\b|\b(?:ba|z)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b/i, 'runs a script downloaded from the network'],
  [/\bchmod\b(?=[^\n;&|]*\s(?:-[a-z]*R|--recursive))[^\n;&|]*\b0?777\b/im, 'opens files to everyone, recursively (chmod -R 777)'],
  [/\bch(?:own|grp)\b[^\n;&|]*\s(?:-[a-zA-Z]*R|--recursive)/m, 'changes ownership recursively'],
  [/\b(?:drop\s+(?:database|table|schema)|truncate\s+table|dropdb)\b/i, 'deletes database data'],
  [command(String.raw`truncate\s+-`), 'cuts files short (truncate)'],
  [/:\s*\(\s*\)\s*\{[^}]*:\s*\|/, 'starts processes without end (fork bomb)'],
  [/\bkill\s+(?:-\S+\s+)*-1(?=\s|$)/im, 'ends every process'],
  [command(String.raw`(?:userdel|deluser|lvremove|vgremove|pvremove)\b|\bzfs\s+destroy\b|\bzpool\s+destroy\b`), 'removes accounts or volumes'],
];

/**
 * What looks risky in a command, in words. It helps the reader and is not a
 * safety check: what it does not name can still destroy data.
 */
export function risksOf(code: string): string[] {
  const joined = code.replace(/\\\r?\n/g, ' ');
  return [...new Set(risks.filter(([re]) => re.test(joined)).map(([, why]) => why))];
}

export const maxSteps = 50;
const maxNameRunes = 64;

/** One line of plain text usable as a name, or ''. */
function plainName(line: string): string {
  const s = [...line]
    .filter((ch) => ch !== '\t' && !isUnsafe(ch))
    .join('')
    .replace(/^\s*(?:#+|[-*+]\s|\d+[.)]\s)\s*/, '')
    .replace(/\*\*|__|`/g, '')
    .replace(/^\s*(?:\d+[.)]\s*|step\s+\d+\s*[:.)-]\s*)/i, '')
    .trim()
    .replace(/:$/, '');
  return [...s].slice(0, maxNameRunes).join('').trim();
}

/** Why no runbook draft can be made of these blocks, or ''. */
export function draftProblem(blocks: Block[]): string {
  const code = blocks.filter((b) => b.kind === 'code' && b.text.trim() !== '');
  if (code.length === 0) return 'The answer has no command block.';
  if (code.length > maxSteps) return `A runbook has ${maxSteps} steps at most.`;
  if (code.some((b) => !b.closed)) return 'A command block is not complete.';
  if (code.some((b) => carryProblem(b.text))) return 'A command block holds control or invisible characters.';
  return '';
}

/** A block scalar, so the command stays readable and exactly as written. */
function literal(text: string): string {
  const lines = text.replace(/\n+$/, '').split('\n');
  const indicator = /^(\s|$)/.test(lines[0]) ? '2' : '';
  return `|${indicator}-\n${lines.map((l) => (l ? `      ${l}` : '')).join('\n')}`;
}

/**
 * A runbook's YAML with one command step per block, each named by the line
 * above it. The editor and the server check it as anything typed there.
 */
export function runbookDraft(title: string, blocks: Block[]): string {
  let out = `name: ${JSON.stringify(plainName(title.split('\n')[0] ?? '') || 'assistant-draft')}\nsteps:\n`;
  let above = '';
  let n = 0;
  for (const b of blocks) {
    if (b.kind === 'text') {
      above = b.text.split('\n').filter((l) => l.trim() !== '').pop() ?? '';
      continue;
    }
    if (b.text.trim() === '') continue;
    n++;
    out += `  - name: ${JSON.stringify(plainName(above) || `Step ${n}`)}\n    run: ${literal(b.text)}\n`;
    above = '';
  }
  return out;
}
