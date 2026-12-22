import { Terminal } from '@xterm/xterm';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Rows } from './buffer';
import { FakeSocket, stubSockets } from './fake-socket.test-util';
import { checkLink, linksAt } from './links';
import { delays, Reconnector } from './reconnect.svelte';
import { searchRows } from './search';
import { TerminalSession } from './session.svelte';

const rows = (lines: [string, boolean?][], cols = 10): Rows => ({
  length: lines.length,
  getLine: (y) =>
    lines[y] && {
      isWrapped: !!lines[y][1],
      translateToString: (_trim?: boolean, start = 0, end = cols) => lines[y][0].padEnd(cols).slice(start, end),
    },
});

describe('terminal search', () => {
  it('finds matches without regard to case, also across a wrapped line', () => {
    const screen = rows([['Error: ab'], ['cd ERROR e'], ['rror', true]]);
    expect(searchRows(screen, 'error', 10)).toEqual([
      { row: 0, col: 0, length: 5 },
      { row: 1, col: 3, length: 5 },
      { row: 1, col: 9, length: 5 },
    ]);
    expect(searchRows(screen, '', 10)).toEqual([]);
  });
});

describe('links (T100)', () => {
  it('takes only http and https, and refuses disguised ones', () => {
    for (const bad of ['javascript:alert(1)', 'file:///etc/passwd', 'ssh://h', 'data:text/html,x', 'not a url', `https://a/${'x'.repeat(3000)}`])
      expect(checkLink(bad), bad.slice(0, 40)).toBeNull();
    expect(checkLink('https://bank.example@evil.example/')!.refused).toContain('user name');
    // A look-alike host shows as what it really is.
    expect(checkLink('https://exаmple.com/')).toMatchObject({ href: 'https://xn--exmple-4nf.com/', refused: '' });
  });

  it('finds addresses on a wrapped line, without trailing punctuation', () => {
    const screen = rows([['see https:'], ['//a.io/x).', true]]);
    expect(linksAt(screen, 1, 10)).toEqual([{ url: 'https://a.io/x', start: { x: 5, y: 1 }, end: { x: 8, y: 2 } }]);
  });
});

describe('output cannot act (T100, T101)', () => {
  beforeEach(() => void stubSockets());
  afterEach(() => vi.unstubAllGlobals());

  it('ignores a clipboard escape sequence', async () => {
    const writeText = vi.fn();
    const readText = vi.fn();
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText, readText } });
    const term = new Terminal({ allowProposedApi: true, logLevel: 'off' });
    const sent: string[] = [];
    term.onData((d) => sent.push(d));
    await new Promise<void>((done) => term.write('\x1b]52;c;ZXZpbA==\x07\x1b]52;c;?\x07', done));
    expect(writeText).not.toHaveBeenCalled();
    expect(readText).not.toHaveBeenCalled();
    expect(sent).toEqual([]);
    term.dispose();
  });

  it('takes a close or error message in the output as text', () => {
    const socket = new FakeSocket('ws://x');
    const written: string[] = [];
    const s = new TerminalSession(socket as unknown as WebSocket, (d) => written.push(new TextDecoder().decode(d)));
    socket.receive('{"type":"connected"}');
    const fake = '{"type":"error","code":"keepalive","message":"x"}';
    socket.receive(new TextEncoder().encode(fake));
    expect(written).toEqual([fake]);
    expect([s.phase, s.lost]).toEqual(['connected', false]);
  });
});

describe('what reconnect follows', () => {
  const end = (reason: string, error?: string, connected = true) => {
    const socket = new FakeSocket('ws://x');
    const s = new TerminalSession(socket as unknown as WebSocket, () => {});
    if (connected) socket.receive('{"type":"connected"}');
    if (error) socket.receive(JSON.stringify({ type: 'error', code: error, message: 'x' }));
    socket.end(1006, reason);
    return s;
  };

  it('follows a lost connection only', () => {
    for (const reason of ['', 'keepalive', 'error']) expect(end(reason).lost, reason).toBe(true);
    for (const reason of ['remote_exit', 'session_ended', 'expired', 'access_revoked', 'sealed', 'pin_revoked', 'shutdown', 'client_closed'])
      expect(end(reason).lost, reason).toBe(false);
    expect(end('', 'auth_failed').lost).toBe(false);
    // Before it was connected: an unreachable host may be tried again, a refusal never.
    expect(end('', 'unreachable', false).unreached).toBe(true);
    expect(end('', 'host_key_changed', false).unreached).toBe(false);
    expect(end('', 'forbidden', false).unreached).toBe(false);
  });

  it('waits longer each time and stops after five failed attempts', () => {
    vi.useFakeTimers();
    const run = vi.fn();
    const r = new Reconnector(run);
    r.connected();
    for (const [i, seconds] of delays.entries()) {
      r.lost();
      expect(r.waiting).toEqual({ attempt: i + 1, seconds });
      vi.advanceTimersByTime(seconds * 1000);
      expect(run).toHaveBeenCalledTimes(i + 1);
    }
    r.lost();
    expect(r.waiting).toBeNull();
    expect(r.announce).toContain('failed');
    r.stop();
    vi.advanceTimersByTime(60_000);
    expect(run).toHaveBeenCalledTimes(5);
    vi.useRealTimers();
  });

  it('reconnects again only after the pane was used, however long it stayed up', () => {
    vi.useFakeTimers();
    const run = vi.fn();
    const r = new Reconnector(run);
    r.connected();
    r.lost();
    vi.advanceTimersByTime(2000);
    r.connected();
    vi.advanceTimersByTime(3_600_000);
    r.lost();
    expect(r.waiting).toBeNull();
    expect(r.announce).toContain('nothing was done');
    expect(run).toHaveBeenCalledTimes(1);
    // The user connects again by hand, or had used the pane.
    r.stop();
    r.connected();
    r.lost();
    vi.advanceTimersByTime(2000);
    r.connected();
    r.used();
    r.lost();
    expect(r.waiting).toEqual({ attempt: 1, seconds: 2 });
    r.stop();
    vi.useRealTimers();
  });
});
