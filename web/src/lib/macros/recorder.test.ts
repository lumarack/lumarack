import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MacroRecorder, recordingNotes, type RecordSource, type ScreenRead } from './recorder.svelte';

/** A screen of logical lines; the cursor is at the end of the last one. */
class Screen implements RecordSource {
  lines: string[] = ['$ '];
  alt = false;
  echo(s: string) {
    this.lines[this.lines.length - 1] += s;
  }
  newline(prompt = '$ ') {
    this.lines.push(prompt);
  }
  altScreen = () => this.alt;
  mark() {
    const y = this.lines.length - 1;
    const x = this.lines[y].length;
    return {
      read: (): ScreenRead => ({
        before: this.lines[y].slice(0, x),
        previous: this.lines[y - 1] ?? '',
        after: this.lines[y].slice(x),
        following: this.lines.slice(y + 1),
      }),
      dispose: () => {},
    };
  }
}

describe('macro recorder (T102)', () => {
  let screen: Screen;
  let rec: MacroRecorder;
  beforeEach(() => {
    vi.useFakeTimers();
    screen = new Screen();
    rec = new MacroRecorder();
    rec.register(1, screen);
    rec.start(1);
  });
  afterEach(() => vi.useRealTimers());

  /** Types each key with its echo (none when echo is false), then Enter and the new line. */
  const enter = (text: string, { echo = true, prompt = '$ ', shown = text } = {}) => {
    for (const ch of text) rec.typed(1, ch);
    if (echo) screen.echo(shown);
    rec.typed(1, '\r');
    screen.newline(prompt);
    rec.lineFeed(1);
  };
  const result = () => {
    rec.stop();
    return rec.result!;
  };

  it('takes the line from the screen and calls a matching one certain', () => {
    enter('uptime');
    expect(result()).toMatchObject({ lines: [{ text: 'uptime', review: false }], omitted: 0 });
  });

  it('follows backspace, Ctrl+U and Ctrl+W', () => {
    for (const k of ['l', 'x', '\x7f', 's', '\x15', 'a', ' ', 'b', '\x17', 'c']) rec.typed(1, k);
    screen.echo('a c');
    rec.typed(1, '\r');
    screen.newline();
    rec.lineFeed(1);
    expect(result().lines).toEqual([{ text: 'a c', review: false }]);
  });

  it('never records what was not echoed, and says so', () => {
    screen.lines = ['Password: '];
    enter('hunter2', { echo: false });
    screen.lines = ['$ '];
    enter('s3cret-token', { echo: false });
    const r = result();
    expect(r.lines).toEqual([]);
    expect(r.omitted).toBe(2);
    expect(recordingNotes(r)[0]).toBe('2 lines were left out: nothing was shown on screen, maybe a password.');
  });

  it('leaves out an echoed answer to a password prompt, and a masked one', () => {
    screen.lines = ['[sudo] password for ann: '];
    enter('hunter2');
    enter('hunter2', { shown: '*******' });
    expect(result()).toMatchObject({ lines: [], omitted: 2 });
  });

  it('leaves out an echoed token, and asks for a look at any answer to a question', () => {
    screen.lines = ['API key: '];
    enter('abc123');
    screen.lines = ['Project name: '];
    enter('rack', { prompt: '$ ' });
    expect(result()).toMatchObject({ lines: [{ text: 'rack', review: true }], omitted: 1 });
  });

  it('marks completion and history for review, keeping what the screen shows', () => {
    for (const k of ['s', 'y', 's', '\t']) rec.typed(1, k);
    screen.echo('systemctl ');
    rec.typed(1, '\r');
    screen.newline();
    rec.lineFeed(1);
    rec.typed(1, '\x1b[A');
    screen.echo('df -h');
    rec.typed(1, '\r');
    screen.newline();
    rec.lineFeed(1);
    expect(result().lines).toEqual([
      { text: 'systemctl', review: true },
      { text: 'df -h', review: true },
    ]);
  });

  it('records a paste line by line, only lines the screen shows', () => {
    rec.typed(1, '\x1b[200~ls\rsudo -s\rhunter2\r\x1b[201~');
    screen.echo('ls');
    screen.newline('$ sudo -s');
    rec.lineFeed(1);
    screen.newline('Password: ');
    rec.lineFeed(1);
    screen.newline('# ');
    rec.lineFeed(1);
    const r = result();
    expect(r.lines.map((l) => l.text)).toEqual(['ls', 'sudo -s']);
    expect(r.omitted).toBe(1);
  });

  it('skips a full-screen program, drops a line on Ctrl+C and records nothing from output', () => {
    screen.alt = true;
    enter('dd');
    screen.alt = false;
    rec.typed(1, 'r');
    rec.typed(1, 'm');
    rec.typed(1, '\x03');
    screen.newline();
    screen.echo('output of a command');
    rec.lineFeed(1);
    const r = result();
    expect(r).toMatchObject({ lines: [], altSkipped: true, omitted: 0 });
  });

  it('waits at most a second for the echo', () => {
    for (const k of 'id') rec.typed(1, k);
    rec.typed(1, '\r');
    screen.echo('id');
    vi.advanceTimersByTime(1000);
    expect(rec.count).toBe(1);
  });

  it('keeps nothing after Cancel or a closed terminal', () => {
    enter('uptime');
    rec.cancel();
    expect(rec.result).toBeNull();
    rec.start(1);
    enter('uptime');
    rec.unregister(1);
    expect(rec.pane).toBeNull();
    expect(rec.result).toBeNull();
    expect(rec.notice).toContain('dropped');
  });
});
