// Recording a macro (R0.10, T102). A line is read from the terminal's
// screen, from where the cursor was when its typing began, never from the
// keys: what the host did not echo (a password at a prompt) cannot be
// recorded. The typed keys are held only until the screen is read, to tell
// whether it shows what was typed. Everything stays in this object's memory
// until the user saves in the macro editor; nothing is logged or sent.
import { looksLikePasswordPrompt } from '../terminal/session.svelte';

/** What the screen shows around a mark: the text before it on its logical line, from it, and the logical lines after. */
export interface ScreenRead {
  before: string;
  previous: string;
  after: string;
  following: string[];
}

/** A place on the screen that scrolls with its text. */
export interface ScreenMark {
  /** Null once the line is gone (cleared or scrolled away). */
  read(): ScreenRead | null;
  dispose(): void;
}

/** A terminal that can be recorded. */
export interface RecordSource {
  altScreen(): boolean;
  /** A mark at the cursor, or null where none can be made. */
  mark(): ScreenMark | null;
}

export interface RecordedLine {
  text: string;
  /** The screen differs from what was typed, or keys edited the line. */
  review: boolean;
}

export interface Recording {
  lines: RecordedLine[];
  /** Lines left out because the screen did not show them, or they answered a password prompt. */
  omitted: number;
  /** Input in a full-screen program was skipped. */
  altSkipped: boolean;
  /** Lines past the recorder's own bound were dropped. */
  cut: boolean;
}

/** How long Enter waits for the echo. */
export const echoWaitMs = 1000;
/** The recorder keeps this many lines; a macro takes fewer and the editor says so. */
export const maxRecorded = 100;

interface Line {
  typed: string;
  edited: boolean;
  /** Null for a line begun before the one before it was read (type-ahead or a paste). */
  mark: ScreenMark | null;
}

const unsafe = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;
/** An escape sequence, or one character. */
const tokens = /\x1b(?:\[[0-?]*[ -/]*[@-~]|O[\s\S]|[\s\S])?|[\s\S]/gu;

/** A prompt for something secret, which some programs echo (T102). */
const asksSecret = (prompt: string) =>
  looksLikePasswordPrompt(prompt) || /(token|secret|api[ _-]?key|verification code|one[- ]time|otp|\bpin)\b[^:]{0,40}:\s*$/i.test(prompt);

export class MacroRecorder {
  /** The pane being recorded, or null. */
  pane = $state<number | null>(null);
  /** Lines recorded so far. */
  count = $state(0);
  /** What Stop made, until the editor takes or drops it. */
  result = $state<Recording | null>(null);
  /** Why a recording was dropped, for the page to say. */
  notice = $state('');

  #sources = new Map<number, RecordSource>();
  #line: Line | null = null;
  #pending: { line: Line; timer: ReturnType<typeof setTimeout> }[] = [];
  #marks: ScreenMark[] = [];
  /** The last marked line's mark and how far the lines after it were matched. */
  #anchor: { mark: ScreenMark; next: number } | null = null;
  #out: Recording = empty();
  #afterReturn = false;

  register(pane: number, source: RecordSource) {
    this.#sources.set(pane, source);
  }

  /** The pane's terminal went: a recording in it is dropped. */
  unregister(pane: number) {
    this.#sources.delete(pane);
    if (this.pane !== pane) return;
    this.cancel();
    this.notice = 'The recording was dropped: its terminal closed.';
  }

  canRecord(pane: number): boolean {
    return this.#sources.has(pane);
  }

  start(pane: number): boolean {
    if (!this.#sources.has(pane)) return false;
    this.cancel();
    this.notice = '';
    this.pane = pane;
    return true;
  }

  /** The user's own input to a pane (never the terminal's answers to the host). */
  typed(pane: number, data: string) {
    if (pane !== this.pane) return;
    const source = this.#sources.get(pane);
    if (!source) return;
    if (source.altScreen()) {
      this.#out.altSkipped = true;
      this.#drop();
      return;
    }
    for (const [token] of data.replace(/\x1b\[20[01]~/g, '').matchAll(tokens)) this.#key(source, token);
  }

  #key(source: RecordSource, token: string) {
    const afterReturn = this.#afterReturn;
    this.#afterReturn = token === '\r';
    if (token === '\n' && afterReturn) return;
    if (token === '\r' || token === '\n') return this.#enter();
    if (token === '\x03') return this.#drop();
    if (!this.#line) {
      const mark = this.#pending.length === 0 ? source.mark() : null;
      if (mark) this.#marks.push(mark);
      this.#line = { typed: '', edited: false, mark };
    }
    const line = this.#line;
    const code = token.codePointAt(0)!;
    if (token === '\x7f' || token === '\b') {
      if (line.typed === '') line.edited = true;
      line.typed = [...line.typed].slice(0, -1).join('');
    } else if (token === '\x15') line.typed = '';
    else if (token === '\x17') line.typed = line.typed.replace(/\S*\s*$/, '');
    // Tab, history, cursor keys and other control keys: the screen decides.
    else if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) line.edited = true;
    else line.typed += token;
  }

  #drop() {
    this.#line = null;
  }

  #enter() {
    const line = this.#line;
    this.#line = null;
    if (!line || (line.typed.trim() === '' && !line.edited)) return;
    const timer = setTimeout(() => this.#resolveNext(), echoWaitMs);
    this.#pending.push({ line, timer });
  }

  /** The terminal processed a line feed: the echo of the oldest waiting line is complete. */
  lineFeed(pane: number) {
    if (pane === this.pane) this.#resolveNext();
  }

  #resolveNext() {
    const p = this.#pending.shift();
    if (!p) return;
    clearTimeout(p.timer);
    const got = p.line.mark ? this.#readMarked(p.line, p.line.mark) : this.#readLater(p.line);
    if (!got) {
      this.#out.omitted++;
      return;
    }
    if (this.#out.lines.length >= maxRecorded) {
      this.#out.cut = true;
      return;
    }
    const text = got.text.replace(unsafe, '');
    this.#out.lines.push({ text, review: got.review || text !== got.text });
    this.count = this.#out.lines.length;
  }

  #readMarked(line: Line, mark: ScreenMark): RecordedLine | null {
    this.#anchor = { mark, next: 0 };
    const read = mark.read();
    if (!read) return null;
    if (asksSecret(read.before.trim() ? read.before : read.previous)) return null;
    const shown = read.after.trimEnd();
    const typed = line.typed.trimEnd();
    if (shown.trim() === '') return null;
    // An answer to a question: the user looks at it before saving.
    const asked = (read.before.trim() ? read.before : read.previous).trimEnd().endsWith(':');
    if (!line.edited && shown === typed) return { text: shown, review: asked };
    // Not the echo of what was typed (masked, or other output): leave it out.
    if (!line.edited && !shown.includes(typed.trim()) && shown[0] !== typed[0]) return null;
    return { text: shown, review: true };
  }

  /** A line without a mark counts only if a later screen line ends with exactly what was typed. */
  #readLater(line: Line): RecordedLine | null {
    const typed = line.typed.trim();
    const anchor = this.#anchor;
    const read = anchor?.mark.read();
    if (!typed || !anchor || !read) return null;
    for (let i = anchor.next; i < read.following.length; i++) {
      const row = read.following[i].trimEnd();
      if (!row.endsWith(typed)) continue;
      anchor.next = i + 1;
      return asksSecret(row.slice(0, -typed.length)) ? null : { text: typed, review: true };
    }
    return null;
  }

  /** Ends the recording and leaves the result for the editor. A line not entered is not kept. */
  stop() {
    if (this.pane === null) return;
    while (this.#pending.length) this.#resolveNext();
    const out = this.#out;
    this.#clear();
    this.result = out;
  }

  /** Drops the recording, and any result. */
  cancel() {
    this.#clear();
    this.result = null;
  }

  #clear() {
    for (const p of this.#pending) clearTimeout(p.timer);
    for (const m of this.#marks) m.dispose();
    this.#pending = [];
    this.#marks = [];
    this.#anchor = null;
    this.#line = null;
    this.#afterReturn = false;
    this.#out = empty();
    this.count = 0;
    this.pane = null;
  }
}

function empty(): Recording {
  return { lines: [], omitted: 0, altSkipped: false, cut: false };
}

/** What the review says about lines that are not there. */
export function recordingNotes(r: Recording): string[] {
  const notes: string[] = [];
  if (r.omitted > 0)
    notes.push(`${r.omitted === 1 ? '1 line was' : `${r.omitted} lines were`} left out: nothing was shown on screen, maybe a password.`);
  if (r.altSkipped) notes.push('What was typed in a full-screen program (such as vim or top) was not recorded.');
  if (r.cut) notes.push(`Only the first ${maxRecorded} lines were kept.`);
  return notes;
}
