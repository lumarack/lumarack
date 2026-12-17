import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { vi } from 'vitest';
import { Api } from '../api';
import { fakeServer, operator } from '../fake-server.test-util';
import { FakeSocket, stubSockets } from './fake-socket.test-util';
import { newGroupId } from './multiexec';
import { activeEveryMs, chunkBytes, chunks, endText, frameMirror, frameTyped, TerminalSession } from './session.svelte';

let sockets: FakeSocket[];
beforeEach(() => {
  sockets = stubSockets();
});
afterEach(() => vi.unstubAllGlobals());

function open(now = () => 0) {
  const sock = new FakeSocket('ws://x/');
  const out: Uint8Array[] = [];
  const s = new TerminalSession(sock as unknown as WebSocket, (d) => out.push(d), now);
  return { sock, s, out };
}

describe('terminal socket', () => {
  it('offers the CSRF token as a subprotocol, never in the URL', async () => {
    fakeServer({ 'GET /api/session': { status: 200, body: operator } });
    const api = new Api(() => {});
    expect(api.terminalSocket('/api/workspaces/w1/hosts/h1/endpoints/e1/terminal', 80, 24)).toBeNull();
    await api.session();
    api.terminalSocket('/api/workspaces/w1/hosts/h1/endpoints/e1/terminal', 80, 24);
    const sock = sockets[0];
    expect(sock.url).toBe('ws://localhost:3000/api/workspaces/w1/hosts/h1/endpoints/e1/terminal?cols=80&rows=24');
    expect(sock.url).not.toContain('csrf');
    expect(sock.protocols).toEqual(['lumarack.terminal.v1', 'lumarack.csrf.csrf-operator']);
    expect(sock.binaryType).toBe('arraybuffer');
    expect(() => api.terminalSocket('//evil.example/api/x', 80, 24)).toThrow();
  });

  it('opens the desktop socket on the loopback base, with the ticket as a subprotocol', async () => {
    fakeServer({ 'GET /api/session': { status: 200, body: operator } });
    const api = new Api(() => {});
    await api.session();
    const ticket = { ticket: 'A'.repeat(43), base: 'ws://127.0.0.1:41234' };
    api.terminalSocket('/api/workspaces/w1/hosts/h1/endpoints/e1/terminal', 80, 24, ticket);
    expect(sockets[0].url).toBe('ws://127.0.0.1:41234/api/workspaces/w1/hosts/h1/endpoints/e1/terminal?cols=80&rows=24');
    expect(sockets[0].protocols).toEqual(['lumarack.terminal.v1', 'lumarack.csrf.csrf-operator', `lumarack.desktop.${'A'.repeat(43)}`]);
    // Windows: no base, the page's own host.
    api.terminalSocket('/api/workspaces/w1/hosts/h1/endpoints/e1/terminal', 80, 24, { ticket: 'A'.repeat(43) });
    expect(sockets[1].url).toBe('ws://localhost:3000/api/workspaces/w1/hosts/h1/endpoints/e1/terminal?cols=80&rows=24');
  });

  it('asks for a ticket for one path and refuses a base that is not the loopback listener', async () => {
    const good = 'A'.repeat(43);
    const path = '/api/workspaces/w1/hosts/h1/endpoints/e1/terminal';
    for (const [base, ok] of [
      ['ws://127.0.0.1:41234', true],
      ['ws://evil.example:80', false],
      ['ws://127.0.0.1.evil.example:80', false],
      ['wss://127.0.0.1:1', false],
      ['ws://127.0.0.1:1/x', false],
    ] as const) {
      const fake = fakeServer({
        'GET /api/session': { status: 200, body: operator },
        'POST /api/desktop/socket-ticket': { status: 200, body: { ticket: good, base } },
      });
      const api = new Api(() => {});
      await api.session();
      const res = await api.socketTicket(path);
      expect(res.ok, base).toBe(ok);
      if (ok) expect(fake.bodyOf('POST', '/api/desktop/socket-ticket')).toEqual({ path });
    }
  });
});

describe('terminal session', () => {
  it('writes output only once connected, and sends nothing before', () => {
    const { sock, s, out } = open();
    expect(s.phase).toBe('connecting');
    sock.receive(new Uint8Array([1]));
    s.input('ls\r');
    s.resize(80, 24);
    s.active();
    expect(out).toHaveLength(0);
    expect(sock.sent).toHaveLength(0);

    sock.receive('{"type":"connected"}');
    expect(s.phase).toBe('connected');
    sock.receive(new TextEncoder().encode('<b>hi</b>'));
    expect(new TextDecoder().decode(out[0])).toBe('<b>hi</b>');
  });

  it('shows the server error message, and a known close reason otherwise', () => {
    const { sock, s } = open();
    sock.receive('{"type":"error","code":"host_key_unconfirmed","message":"The host key is not confirmed."}');
    sock.end(4001, 'host_key_unconfirmed');
    expect(s.phase).toBe('closed');
    expect(s.ended).toEqual({ code: 'host_key_unconfirmed', message: 'The host key is not confirmed.' });

    const b = open();
    b.sock.receive('{"type":"connected"}');
    b.sock.end(1000, 'remote_exit');
    expect(b.s.ended?.message).toBe('The shell on the host ended.');
  });

  it('never shows an unknown close reason', () => {
    expect(endText('<b>server text</b>', true)).toBe('The connection to the server was lost.');
    expect(endText('', false)).toBe('The terminal could not connect to the server.');
  });

  it('splits large input into messages below the server limit', () => {
    const big = 'x'.repeat(chunkBytes * 2 + 10);
    // Each frame is the tag byte and up to chunkBytes of input (T9.4).
    expect(chunks(big).map((c) => c.length)).toEqual([chunkBytes + 1, chunkBytes + 1, 11]);
    expect(chunks(big).every((c) => c[0] === frameTyped)).toBe(true);
    expect(chunks('y', frameMirror)[0]).toEqual(Uint8Array.of(frameMirror, 0x79));
    const { sock, s } = open();
    sock.receive('{"type":"connected"}');
    s.input(big);
    expect(sock.sent).toHaveLength(3);
    expect(sock.sent.every((d) => typeof d !== 'string' && d.length < 64 << 10)).toBe(true);
    expect(sock.input()).toBe(big);
  });

  it('reports activity at most once per interval, and input never counts', () => {
    let now = 0;
    const { sock, s } = open(() => now);
    sock.receive('{"type":"connected"}');
    s.input('typed by xterm');
    expect(sock.controls()).toEqual([]);
    s.active();
    s.active();
    now = activeEveryMs - 1;
    s.active();
    expect(sock.controls()).toEqual([{ type: 'active' }]);
    now = activeEveryMs;
    s.active();
    expect(sock.controls()).toEqual([{ type: 'active' }, { type: 'active' }]);
  });

  it('sends only valid sizes and closes with 1000', () => {
    const { sock, s } = open();
    sock.receive('{"type":"connected"}');
    s.resize(501, 24);
    s.resize(120, 40);
    expect(sock.controls()).toEqual([{ type: 'resize', cols: 120, rows: 40 }]);
    s.close();
    expect(sock.closedWith).toBe(1000);
    expect(s.ended?.code).toBe('client_closed');
  });

  it('ends at once without a session', () => {
    const s = new TerminalSession(null, () => {});
    expect(s.phase).toBe('closed');
    expect(s.ended?.code).toBe('session_ended');
  });
});

describe('host statistics (T9.1)', () => {
  it('sends the switch only once connected and only on change, and ignores samples while off', () => {
    const { sock, s } = open();
    s.setStats(true);
    expect(sock.sent).toHaveLength(0);
    sock.receive('{"type":"connected"}');
    expect(sock.controls()).toEqual([{ type: 'stats', on: true }]);
    s.setStats(true);
    expect(sock.controls()).toHaveLength(1);

    sock.receive('{"type":"stats","cpu":12,"mem_total":100,"mem_used":50,"load":[1,2,3],"uptime":60}');
    expect(s.stats?.cpu).toBe(12);
    expect(s.stats?.mem).toEqual({ used: 50, total: 100 });
    expect(s.stats?.disk).toBeNull();
    sock.receive('{"type":"stats","state":"backoff"}');
    expect(s.stats).toBeNull();
    expect(s.statsState).toBe('backoff');

    s.setStats(false);
    expect(sock.controls().at(-1)).toEqual({ type: 'stats', on: false });
    sock.receive('{"type":"stats","cpu":99}');
    expect(s.stats).toBeNull();
    // Back on: a state that lasted until now is cleared, a final one kept.
    s.setStats(true);
    expect(s.statsState).toBeNull();
    sock.receive('{"type":"stats","state":"unsupported"}');
    s.setStats(false);
    s.setStats(true);
    expect(s.statsState).toBe('unsupported');
  });
});

describe('moving a terminal (T9.2b)', () => {
  const ticket = 'T'.repeat(43);

  it('detaches with one message, then sends nothing and resolves with the ticket', async () => {
    const { sock, s, out } = open();
    expect(await s.detach()).toBeNull();
    expect(sock.sent).toHaveLength(0);
    sock.receive('{"type":"connected"}');
    s.setStats(true);
    const moved = s.detach();
    expect(s.phase).toBe('moving');
    s.input('ls\r');
    s.resize(100, 30);
    s.active();
    s.setStats(true);
    expect(sock.controls()).toEqual([{ type: 'stats', on: true }, { type: 'detach' }]);
    expect(sock.input()).toBe('');
    // Output read before the detach still belongs to this screen.
    sock.receive(new Uint8Array([65]));
    expect(out).toHaveLength(1);
    sock.receive(JSON.stringify({ type: 'detached', ticket }));
    expect(await moved).toBe(ticket);
    sock.end(4002, 'moved');
    expect(s.ended).toEqual({ code: 'moved', message: 'The terminal moved to another window.' });
  });

  it('resolves null for a malformed ticket, or when the socket closes first', async () => {
    const a = open();
    a.sock.receive('{"type":"connected"}');
    const p = a.s.detach();
    a.sock.receive('{"type":"detached","ticket":"x,lumarack.csrf.y"}');
    expect(await p).toBeNull();

    const b = open();
    b.sock.receive('{"type":"connected"}');
    const q = b.s.detach();
    b.sock.end(1000, 'detach_expired');
    expect(await q).toBeNull();
    expect(b.s.ended?.message).toBe('The terminal was not moved to another window in time and was closed.');
  });

  it('an attached terminal sends a changed size, then its own, once connected', () => {
    const sock = new FakeSocket('ws://x/');
    const s = new TerminalSession(sock as unknown as WebSocket, () => {}, undefined, [120, 40]);
    expect(sock.sent).toHaveLength(0);
    sock.receive('{"type":"connected"}');
    expect(s.phase).toBe('connected');
    expect(sock.controls()).toEqual([
      { type: 'resize', cols: 120, rows: 39 },
      { type: 'resize', cols: 120, rows: 40 },
    ]);
  });

  it('opens the attach route with the ticket as a subprotocol and no query', async () => {
    fakeServer({ 'GET /api/session': { status: 200, body: operator } });
    const api = new Api(() => {});
    const path = '/api/workspaces/w1/hosts/h1/endpoints/e1/terminal';
    expect(api.terminalAttachSocket(path, ticket)).toBeNull();
    await api.session();
    api.terminalAttachSocket(path, ticket);
    const sock = sockets[0];
    expect(sock.url).toBe('ws://localhost:3000/api/workspaces/w1/hosts/h1/endpoints/e1/terminal/attach');
    expect(sock.protocols).toEqual(['lumarack.terminal.v1', 'lumarack.csrf.csrf-operator', `lumarack.reattach.${ticket}`]);
    expect(() => api.terminalAttachSocket(path, 'a, lumarack.x')).toThrow();
    expect(() => api.terminalAttachSocket('//evil.example/api/x', ticket)).toThrow();
  });
});

describe('Telnet session (T9.7)', () => {
  function openTelnet() {
    const sock = new FakeSocket('ws://x/');
    const s = new TerminalSession(sock as unknown as WebSocket, () => {}, () => 0, null, { telnet: true });
    return { sock, s };
  }

  it('keeps a valid path from the connected message, and sends no stats, detach, group or live', async () => {
    const { sock, s } = openTelnet();
    sock.receive('{"type":"connected","recording":true,"path":"jump"}');
    expect(s.path).toBe('jump');
    expect(s.recording).toBe(true);
    s.setStats(true);
    s.joinGroup(newGroupId(), false);
    s.setLive(true);
    expect(await s.detach()).toBeNull();
    expect(s.phase).toBe('connected');
    s.resize(100, 30);
    expect(sock.controls()).toEqual([{ type: 'resize', cols: 100, rows: 30 }]);
  });

  it('ignores an unknown path, and an SSH session never takes one', () => {
    const t = openTelnet();
    t.sock.receive('{"type":"connected","path":"<b>x</b>"}');
    expect(t.s.path).toBeNull();
    const { sock, s } = open();
    sock.receive('{"type":"connected","path":"direct"}');
    expect(s.path).toBeNull();
  });

  it('has constant texts for the Telnet end reasons', () => {
    expect(endText('telnet_disabled', true)).toBe('Telnet was turned off for this workspace.');
    expect(endText('target_changed', true)).toBe('The Telnet target was changed or removed.');
    expect(endText('idle', true)).toBe('The Telnet connection was closed after 15 minutes without traffic.');
    expect(endText('remote_closed', true)).toBe('The device closed the connection.');
  });
});
