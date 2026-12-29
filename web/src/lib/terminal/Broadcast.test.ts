import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { FakeSocket, stubSockets } from './fake-socket.test-util';
import { isGroupId, lineProblem, newGroupId, sendLine } from './multiexec';
import { Broadcast, prodFirst } from './multiexec.svelte';
import { looksLikePasswordPrompt, TerminalSession } from './session.svelte';
import { TerminalTabs } from './tabs.svelte';
import Terminals from './Terminals.svelte';

/** xterm needs WebGL; a stand-in with the same surface. */
interface FakeXterm {
  data?: (d: string) => void;
  key?: (e: KeyboardEvent) => boolean;
}
const xt = vi.hoisted(() => ({ all: [] as FakeXterm[] }));
vi.mock('./xterm', () => ({
  webglSupported: () => true,
  createXterm: async () => {
    const t = {
      data: undefined as ((d: string) => void) | undefined,
      key: undefined as ((e: KeyboardEvent) => boolean) | undefined,
      write() {},
      onData(f: (d: string) => void) {
        t.data = f;
      },
      onBinary() {},
      setOptions() {},
      onBell() {},
      selection: () => '',
      search: () => [],
      showMatch() {},
      onLink() {},
      onLineFeed() {},
      onDirectory() {},
      altScreen: () => false,
      mark: () => null,
      onKey(f: (e: KeyboardEvent) => boolean) {
        t.key = f;
      },
      paste(text: string) {
        t.data?.(text);
      },
      setFontSize() {},
      fit() {},
      cols: 80,
      rows: 24,
      onResize() {},
      onLost() {},
      focus() {},
      dispose: vi.fn(),
      setHighlightRules() {},
      setHighlighting() {},
    };
    xt.all.push(t);
    return t;
  },
}));

const g = 'AAAAAAAAAAAAAAAAAAAAAA';

let sockets: FakeSocket[];
beforeEach(() => {
  sockets = stubSockets();
  xt.all = [];
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      disconnect() {}
    },
  );
});
afterEach(() => vi.unstubAllGlobals());

function session() {
  const sock = new FakeSocket('ws://x/');
  const s = new TerminalSession(sock as unknown as WebSocket, () => {});
  sock.receive('{"type":"connected"}');
  return { sock, s };
}

describe('MultiExec helpers', () => {
  it('makes 16-byte base64url group IDs', () => {
    const id = newGroupId();
    expect(isGroupId(id)).toBe(true);
    expect(newGroupId()).not.toBe(id);
    expect(isGroupId('short')).toBe(false);
    expect(isGroupId('AAAAAAAAAAAAAAAAAAAA/A')).toBe(false);
  });

  it('bounds a line like the server', () => {
    expect(lineProblem('uptime')).toBe('');
    expect(lineProblem('')).not.toBe('');
    expect(lineProblem('a\nb')).not.toBe('');
    expect(lineProblem('a\rb')).not.toBe('');
    expect(lineProblem('a\0b')).not.toBe('');
    expect(lineProblem('é'.repeat(2049))).not.toBe('');
    expect(lineProblem('x'.repeat(4096))).toBe('');
    // Control characters a line editor acts on, as on the server (review M3).
    for (const bad of ['ls\x0fid', '-rf /x\x01rm ', '\x1b[H', 'a\x7f', 'a\x85']) expect(lineProblem(bad), bad).not.toBe('');
    expect(lineProblem('a\tb')).toBe('');
  });

  it('recognises password prompts on the last line only', () => {
    expect(looksLikePasswordPrompt('$ sudo ls\r\n[sudo] password for ann: ')).toBe(true);
    expect(looksLikePasswordPrompt('Password:')).toBe(true);
    expect(looksLikePasswordPrompt("Enter passphrase for key '/root/.ssh/id_ed25519': ")).toBe(true);
    expect(looksLikePasswordPrompt('\x1b[1mPassword:\x1b[0m ')).toBe(true);
    expect(looksLikePasswordPrompt('Password:\r\nok\r\n$ ')).toBe(false);
    expect(looksLikePasswordPrompt('$ echo password')).toBe(false);
  });

  it('lists prod first', () => {
    const xs = [{ environment: 'lab' as const }, { environment: null }, { environment: 'prod' as const }];
    expect(prodFirst(xs).map((x) => x.environment)).toEqual(['prod', 'lab', null]);
  });

  it('sends the line body and refuses a malformed answer', async () => {
    const server = fakeServer({
      'GET /api/session': { status: 200, body: operator },
      'POST /api/workspaces/w1/multiexec/lines': [
        { status: 200, body: { members: [{ connection: 'c1', hostId: 'h1', result: 'sent' }] } },
        { status: 200, body: { members: [{ connection: 'c1', hostId: 'h1', result: '<b>x</b>' }] } },
      ],
    });
    const api = new Api(() => {});
    await api.session();
    const body = { group: g, line: 'uptime', secret: false, confirmDestructive: false };
    expect((await sendLine(api, 'w1', body)).ok).toBe(true);
    expect(server.bodyOf('POST', '/api/workspaces/w1/multiexec/lines')).toEqual(body);
    expect((await sendLine(api, 'w1', body)).ok).toBe(false);
  });
});

describe('MultiExec session', () => {
  it('joins over its own socket and follows the server', () => {
    const { sock, s } = session();
    s.joinGroup(g, false);
    expect(sock.controls()).toEqual([{ type: 'group', group: g }]);
    expect(s.group?.state).toBe('pending');
    sock.receive(`{"type":"group","state":"joined","group":"${g}","live":false}`);
    expect(s.group?.state).toBe('joined');
    // Another group's message, or an unknown word, changes nothing.
    sock.receive('{"type":"group","state":"left","group":"BBBBBBBBBBBBBBBBBBBBBB","reason":"revoked"}');
    sock.receive(`{"type":"group","state":"<b>x</b>","group":"${g}"}`);
    expect(s.group?.state).toBe('joined');

    // Mirror frames only while live.
    s.mirror('ls');
    expect(sock.mirrored()).toBe('');
    sock.receive(`{"type":"live","group":"${g}","on":true}`);
    expect(s.group?.live).toBe(true);
    s.mirror('ls');
    s.input('pwd');
    expect(sock.mirrored()).toBe('ls');
    expect(sock.input()).toBe('pwd');

    sock.receive(`{"type":"group","state":"left","group":"${g}","reason":"environment_changed"}`);
    expect(s.group).toMatchObject({ state: 'left', reason: 'environment_changed', live: false });
    s.mirror('x');
    expect(sock.mirrored()).toBe('ls');
  });

  it('sends the typed prod confirmation and a refused code is kept only from the list', () => {
    const { sock, s } = session();
    s.joinGroup(g, true);
    expect(sock.controls()).toEqual([{ type: 'group', group: g, confirm: 'prod' }]);
    sock.receive(`{"type":"group","state":"refused","group":"${g}","code":"evil"}`);
    expect(s.group).toMatchObject({ state: 'refused', code: '' });
    s.leaveGroup();
    expect(sock.controls().at(-1)).toEqual({ type: 'group', group: null });
    expect(s.group).toBeNull();
  });

  it('notices a password prompt only while in a group, without keeping output in state', () => {
    const { sock, s } = session();
    sock.receive(new TextEncoder().encode('[sudo] password for ann: '));
    expect(s.passwordPrompt).toBe(false);
    s.joinGroup(g, false);
    sock.receive(`{"type":"group","state":"joined","group":"${g}","live":false}`);
    sock.receive(new TextEncoder().encode('[sudo] password for ann: '));
    expect(s.passwordPrompt).toBe(true);
    sock.receive(new TextEncoder().encode('\r\nok\r\n$ '));
    expect(s.passwordPrompt).toBe(false);
  });
});

describe('Broadcast', () => {
  it('fans live input out to the other joined members, and turns live off when idle', () => {
    let now = 0;
    const sessions = new Map<number, TerminalSession>();
    const socks = new Map<number, FakeSocket>();
    const pane = (id: number) =>
      ({ id, workspace: 'w1', environment: id === 3 ? 'prod' : 'lab', hostName: `h${id}` }) as ReturnType<TerminalTabs['pane']>;
    for (const id of [1, 2, 3]) {
      const { sock, s } = session();
      sessions.set(id, s);
      socks.set(id, sock);
    }
    const b = new Broadcast(sessions, pane, () => now);
    b.start([1, 2, 3], 'w1', true);
    expect(socks.get(1)!.controls()).toEqual([{ type: 'group', group: b.id }]);
    expect(socks.get(3)!.controls()).toEqual([{ type: 'group', group: b.id, confirm: 'prod' }]);
    for (const id of [1, 2]) socks.get(id)!.receive(`{"type":"group","state":"joined","group":"${b.id}","live":false}`);
    socks.get(3)!.receive(`{"type":"group","state":"refused","group":"${b.id}","code":"confirm_prod"}`);
    expect(b.joined).toEqual([1, 2]);
    expect(b.modeOf(1)).toBe('line');
    expect(b.modeOf(3)).toBeNull();

    b.setLive(true);
    expect(socks.get(1)!.controls().at(-1)).toEqual({ type: 'live', on: true });
    for (const id of [1, 2]) socks.get(id)!.receive(`{"type":"live","group":"${b.id}","on":true}`);
    expect(b.live).toBe(true);
    b.mirror(1, 'top\r');
    expect(socks.get(1)!.mirrored()).toBe('');
    expect(socks.get(2)!.mirrored()).toBe('top\r');
    expect(socks.get(3)!.mirrored()).toBe('');

    now += 10 * 60_000 - 1;
    b.idleCheck();
    expect(socks.get(1)!.controls().at(-1)).toEqual({ type: 'live', on: true });
    now += 1;
    b.idleCheck();
    expect(socks.get(1)!.controls().at(-1)).toEqual({ type: 'live', on: false });

    b.stop();
    expect(b.id).toBeNull();
    expect(socks.get(2)!.controls().at(-1)).toEqual({ type: 'group', group: null });
  });
});

const ws = '/api/workspaces/w1';
const unset = { value: null, source: 'default' };
const settings: Reply = {
  status: 200,
  body: {
    settings: {},
    resolved: {
      environment: unset,
      ssh_credential_profile: { ...unset, name: null },
      bmc_credential_profile: { ...unset, name: null },
      jump_host: unset,
      ssh_user: unset,
      ssh_port: unset,
      terminal_font_size: unset,
      default_tags: unset,
      host_stats: unset,
      shell_prompt: unset,
      bmc_actions: unset,
    },
  },
};

describe('Broadcast UI', () => {
  async function setup(lines: Reply[]) {
    const server = fakeServer({
      'GET /api/session': { status: 200, body: operator },
      [`GET ${ws}/hosts/h1/settings`]: settings,
      [`GET ${ws}/hosts/h2/settings`]: settings,
      [`POST ${ws}/multiexec/lines`]: lines,
    });
    const api = new Api(() => {});
    await api.session();
    const tabs = new TerminalTabs();
    tabs.open({ workspace: 'w1', hostId: 'h1', hostName: 'db-01', environment: 'prod', endpointId: 'e1', endpoint: '10.0.0.5:22' });
    tabs.open({ workspace: 'w1', hostId: 'h2', hostName: 'web-01', environment: 'lab', endpointId: 'e2', endpoint: '10.0.0.6:22' });
    render(Terminals, {
      props: { tabs, isShortcut: () => false, onShowHostKey: () => {}, canBroadcast: true },
      context: new Map<symbol, unknown>([...apiContext(api)]),
    });
    await waitFor(() => expect(sockets).toHaveLength(2));
    for (const s of sockets) s.receive('{"type":"connected"}');
    await waitFor(() => expect(tabs.sessions.size).toBe(2));
    return { server, tabs };
  }

  it('forms a group with the typed prod confirmation, marks members, sends lines and secrets', async () => {
    const sent = { status: 200, body: { members: [{ connection: 'c1', hostId: 'h1', result: 'sent' }, { connection: 'c2', hostId: 'h2', result: 'sent' }] } };
    const { server, tabs } = await setup([
      sent,
      { status: 428, body: { error: 'The line matches a destructive pattern and needs a confirmation.', code: 'confirm_destructive' } },
      sent,
      sent,
    ]);
    await fireEvent.click(screen.getByRole('button', { name: 'Broadcast to…: db-01' }));
    const picker = await screen.findByRole('dialog', { name: 'Broadcast to terminals' });
    const items = within(picker).getAllByRole('checkbox');
    // Prod first; db-01 was chosen from its tab.
    expect(within(picker).getAllByRole('listitem')[0]).toHaveTextContent('db-01');
    await fireEvent.click(items[1]);
    const go = within(picker).getByRole('button', { name: 'Broadcast to 2 terminals' });
    expect(go).toHaveAttribute('aria-disabled', 'true');
    await fireEvent.input(within(picker).getByLabelText('Type prod to include production hosts'), { target: { value: 'prod' } });
    await fireEvent.click(go);
    expect(sockets[0].controls().at(-1)).toMatchObject({ type: 'group', confirm: 'prod' });
    expect(sockets[1].controls().at(-1)).not.toHaveProperty('confirm');
    const id = tabs.broadcast.id!;
    for (const s of sockets) s.receive(`{"type":"group","state":"joined","group":"${id}","live":false}`);

    const bar = await screen.findByRole('region', { name: 'Broadcast' });
    await waitFor(() => expect(bar).toHaveTextContent('Broadcast to 2 of 2 terminals'));
    expect(screen.getByRole('region', { name: /Terminal on db-01.*broadcast line/ })).toHaveTextContent('Broadcast: line');

    await fireEvent.input(within(bar).getByLabelText('Line for every terminal'), { target: { value: 'uptime' } });
    await fireEvent.click(within(bar).getByRole('button', { name: 'Send line' }));
    await within(bar).findByText('Sent to 2 of 2 terminals.');
    expect(server.bodyOf('POST', `${ws}/multiexec/lines`)).toEqual({ group: id, line: 'uptime', secret: false, confirmDestructive: false });

    await fireEvent.input(within(bar).getByLabelText('Line for every terminal'), { target: { value: 'sudo reboot' } });
    await fireEvent.click(within(bar).getByRole('button', { name: 'Send line' }));
    const confirm = await screen.findByRole('dialog', { name: 'Send a destructive line to 2 terminals?' });
    await fireEvent.click(within(confirm).getByRole('button', { name: 'Send to 2 terminals' }));
    await waitFor(() => expect(server.bodyOf('POST', `${ws}/multiexec/lines`)).toMatchObject({ line: 'sudo reboot', confirmDestructive: true }));

    // A member asks for a password: the bar switches to the secret field.
    sockets[1].receive(new TextEncoder().encode('[sudo] password for ann: '));
    const secret = await within(bar).findByLabelText('Secret for every terminal');
    expect(secret).toHaveAttribute('type', 'password');
    await fireEvent.input(secret, { target: { value: 'hunter2' } });
    await fireEvent.click(within(bar).getByRole('button', { name: 'Send secret' }));
    await waitFor(() => expect(server.bodyOf('POST', `${ws}/multiexec/lines`)).toMatchObject({ line: 'hunter2', secret: true }));
    await waitFor(() => expect((within(bar).getByLabelText('Secret for every terminal') as HTMLInputElement).value).toBe(''));

    // Live mode only after the warning; typed keys reach the other member as mirror frames.
    await fireEvent.click(within(bar).getByRole('button', { name: 'Live mode…' }));
    const warn = await screen.findByRole('dialog', { name: 'Turn on live mode?' });
    expect(warn).toHaveTextContent('including passwords');
    await fireEvent.click(within(warn).getByRole('button', { name: 'Turn on live mode' }));
    expect(sockets[0].controls().at(-1)).toEqual({ type: 'live', on: true });
    for (const s of sockets) s.receive(`{"type":"live","group":"${id}","on":true}`);
    await within(bar).findByText('Broadcast: live');
    expect(xt.all[0].key!(new KeyboardEvent('keydown', { key: 'l' }))).toBe(true);
    xt.all[0].data!('l');
    // xterm's own answer to a query is not a keystroke: never mirrored.
    await Promise.resolve();
    xt.all[0].data!('\x1b[?1;2c');
    expect(sockets[0].input()).toBe('l\x1b[?1;2c');
    expect(sockets[1].mirrored()).toBe('l');
    // A multi-line paste is not sent in live mode (review M4).
    const el = screen.getByRole('region', { name: /Terminal on web-01/ }).querySelector('.screen')!.appendChild(document.createElement('textarea'));
    const ev = new Event('paste', { bubbles: true, cancelable: true });
    Object.defineProperty(ev, 'clipboardData', { value: { getData: () => 'rm -rf /x\nreboot\n' } });
    el.dispatchEvent(ev);
    expect(await screen.findByText(/In live mode, a paste with line breaks/)).toBeInTheDocument();
    expect(sockets[1].input()).toBe('');
    expect(sockets[0].mirrored()).toBe('');

    await fireEvent.click(within(bar).getByRole('button', { name: 'Stop broadcast' }));
    expect(sockets[1].controls().at(-1)).toEqual({ type: 'group', group: null });
    expect(screen.queryByRole('region', { name: 'Broadcast' })).toBeNull();
  });

  it('starts MultiExec from the toolbar with the front tab chosen, prod still typed (R0.10)', async () => {
    await setup([]);
    await fireEvent.click(screen.getByRole('button', { name: 'MultiExec…' }));
    const picker = await screen.findByRole('dialog', { name: 'Broadcast to terminals' });
    // The front tab is web-01, the one opened last.
    expect(within(picker).getAllByRole('checkbox').map((c) => (c as HTMLInputElement).checked)).toEqual([false, true]);
    await fireEvent.click(within(picker).getAllByRole('checkbox')[0]);
    expect(within(picker).getByRole('button', { name: 'Broadcast to 2 terminals' })).toHaveAttribute('aria-disabled', 'true');
  });

  it('explains why MultiExec is off without a connected terminal', async () => {
    const { tabs } = await setup([]);
    for (const s of sockets) s.end(1006);
    await waitFor(() => expect(screen.getByRole('button', { name: 'MultiExec…' })).toHaveAttribute('aria-disabled', 'true'));
    await fireEvent.click(screen.getByRole('button', { name: 'MultiExec…' }));
    expect(tabs.broadcast.picking).toBeNull();
  });

  it('shows why a member left, as fixed text', async () => {
    const { tabs } = await setup([]);
    tabs.broadcast.start(tabs.panes.map((p) => p.id), 'w1', false);
    const id = tabs.broadcast.id!;
    sockets[0].receive(`{"type":"group","state":"refused","group":"${id}","code":"confirm_prod"}`);
    sockets[1].receive(`{"type":"group","state":"joined","group":"${id}","live":false}`);
    sockets[1].receive(`{"type":"group","state":"left","group":"${id}","reason":"revoked"}`);
    const bar = await screen.findByRole('region', { name: 'Broadcast' });
    await waitFor(() => expect(bar).toHaveTextContent('A prod host joins only after you type prod.'));
    expect(bar).toHaveTextContent('You no longer have permission to broadcast here.');
    // No pane carries the marker once it is out of the group.
    expect(screen.queryByRole('region', { name: /receives broadcast/ })).toBeNull();
  });
});

describe('Broadcast and Telnet (T9.7)', () => {
  it('never mirrors keys typed in a Telnet pane, and a Telnet pane never joins', async () => {
    fakeServer({
      'GET /api/session': { status: 200, body: operator },
      [`GET ${ws}/hosts/h1/settings`]: settings,
      [`GET ${ws}/hosts/h2/settings`]: settings,
      [`GET ${ws}/hosts/h3/settings`]: settings,
    });
    const api = new Api(() => {});
    await api.session();
    const tabs = new TerminalTabs();
    tabs.open({ workspace: 'w1', hostId: 'h1', hostName: 'db-01', environment: 'lab', endpointId: 'e1', endpoint: '10.0.0.5:22' });
    tabs.open({ workspace: 'w1', hostId: 'h2', hostName: 'web-01', environment: 'lab', endpointId: 'e2', endpoint: '10.0.0.6:22' });
    tabs.open({ workspace: 'w1', hostId: 'h3', hostName: 'pdu-01', environment: 'lab', endpointId: 't3', endpoint: '10.0.0.9:23' }, 'telnet');
    render(Terminals, {
      props: { tabs, isShortcut: () => false, onShowHostKey: () => {}, canBroadcast: true },
      context: new Map<symbol, unknown>([...apiContext(api)]),
    });
    await waitFor(() => expect(sockets).toHaveLength(3));
    for (const s of sockets) s.receive('{"type":"connected"}');
    await waitFor(() => expect(tabs.sessions.size).toBe(3));
    const by = (part: string) => sockets.find((s) => s.url.includes(part))!;
    const [a, b, t] = [by('/endpoints/e1/'), by('/endpoints/e2/'), by('/telnet/t3/')];
    // Each xterm is made just before its pane's socket, in the same order.
    const tx = xt.all[sockets.indexOf(t)];
    const [pa, pb, pt] = tabs.panes.map((p) => p.id);

    tabs.broadcast.start([pa, pb, pt], 'w1', false);
    expect(tabs.broadcast.members).toEqual([pa, pb]);
    expect(t.controls()).toEqual([]);
    const id = tabs.broadcast.id!;
    for (const s of [a, b]) s.receive(`{"type":"group","state":"joined","group":"${id}","live":true}`);
    await waitFor(() => expect(tabs.broadcast.live).toBe(true));
    const before = [a.sent.length, b.sent.length];

    // Typed in the Telnet pane: only T's own socket takes it.
    expect(tx.key!(new KeyboardEvent('keydown', { key: 'x' }))).toBe(true);
    tx.data!('x');
    await Promise.resolve();
    expect(t.input()).toBe('x');
    expect([a.sent.length, b.sent.length]).toEqual(before);
    expect(a.mirrored()).toBe('');
    expect(b.mirrored()).toBe('');
    // Nor does the broadcast mirror anything into T.
    tabs.broadcast.mirror(pa, 'y');
    expect(b.mirrored()).toBe('y');
    expect(t.mirrored()).toBe('');
  });
});
