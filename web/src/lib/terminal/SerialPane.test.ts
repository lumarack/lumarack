import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator } from '../fake-server.test-util';
import type { SerialPane, SerialSettings } from '../serial/serial';
import { shellContext } from '../shell';
import { FakeSocket, stubSockets } from './fake-socket.test-util';
import { TerminalTabs } from './tabs.svelte';
import Terminals from './Terminals.svelte';

vi.mock('./xterm', () => ({
  webglSupported: () => true,
  createXterm: async () => ({
    write() {},
    onData() {},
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
    onKey() {},
    onResize() {},
    onLost() {},
    fit() {},
    focus() {},
    setFontSize() {},
    dispose() {},
    setHighlightRules() {},
    setHighlighting() {},
    cols: 80,
    rows: 24,
  }),
}));

const s115: SerialSettings = { baud: 115200, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' };
const ticket = 'T'.repeat(43);
const serial = (over: Partial<SerialPane> = {}): SerialPane => ({
  portId: 'id-a',
  label: 'COM3',
  settings: s115,
  hostTied: true,
  confirmProd: true,
  target: 'cable to sw-01',
  ...over,
});
const tied = { workspace: 'w1', hostId: 'h1', hostName: 'sw-01', environment: 'prod' as const, endpointId: 'id-a', endpoint: 'COM3' };
const untied = { workspace: 'w1', hostId: '', hostName: 'Serial', environment: null, endpointId: 'id-b', endpoint: 'COM4' };

let tabs: TerminalTabs;
let reconnect: ReturnType<typeof vi.fn<(p: unknown) => void>>;

async function start(setup: (t: TerminalTabs) => void) {
  fakeServer({
    'GET /api/session': { status: 200, body: operator },
    'POST /api/desktop/socket-ticket': { status: 200, body: { ticket } },
  });
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => false, desktop: () => true })]);
  tabs = new TerminalTabs();
  setup(tabs);
  reconnect = vi.fn();
  render(Terminals, { props: { tabs, isShortcut: () => false, onShowHostKey: () => {}, onSplit: () => {}, canBroadcast: true, onReconnectSerial: reconnect }, context });
  await waitFor(() => expect(FakeSocket.all.length).toBeGreaterThan(0));
}

const connected = (port = 'COM3', settings: SerialSettings = s115) => JSON.stringify({ type: 'connected', recording: false, port, settings });
const pane = (name: RegExp) => screen.getByRole('region', { name });

beforeEach(() => {
  stubSockets();
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
});
afterEach(() => vi.unstubAllGlobals());

describe('serial pane (T10.5b2)', () => {
  it('opens the port’s socket with the settings, host and confirm=prod, and a ticket', async () => {
    await start((t) => t.open(tied, 'serial', { serial: serial() }));
    const sock = FakeSocket.all[0];
    const url = new URL(sock.url);
    expect(url.pathname).toBe('/api/workspaces/w1/serial/id-a/terminal');
    expect(Object.fromEntries(url.searchParams)).toEqual({
      cols: '80',
      rows: '24',
      baud: '115200',
      data_bits: '8',
      parity: 'none',
      stop_bits: '1',
      flow: 'none',
      host: 'h1',
      confirm: 'prod',
    });
    expect(sock.protocols).toContain(`lumarack.desktop.${ticket}`);
    sock.receive(connected());
    // Nothing but what a serial socket takes: no stats, group, live or detach.
    await screen.findByText('Connected');
    expect(sock.controls().every((c) => ['resize', 'active'].includes(String(c.type)))).toBe(true);
  });

  it('shows the badge, port, host, environment and line settings, always', async () => {
    await start((t) => t.open(tied, 'serial', { serial: serial() }));
    const p = pane(/^Serial console on COM3, host sw-01/);
    expect(within(p).getByText('Serial')).toBeInTheDocument();
    expect(within(p).getByText('sw-01')).toBeInTheDocument();
    expect(within(p).getByText('prod')).toBeInTheDocument();
    expect(within(p).getAllByText('COM3').length).toBeGreaterThan(0);
    expect(within(p).getByText('115200 8N1')).toBeInTheDocument();
    // The line as the server reports it replaces what was asked.
    FakeSocket.all[0].receive(connected('COM3', { ...s115, baud: 9600, parity: 'even', stop_bits: 2 }));
    expect(await within(p).findByText('9600 8E2')).toBeInTheDocument();
    // The tab says Serial too, with the environment.
    const bar = screen.getByRole('list', { name: 'Terminals' });
    expect(within(bar).getByText('Serial')).toBeInTheDocument();
    expect(within(bar).getByText('prod')).toBeInTheDocument();
  });

  it('says there is no host, and that no environment was checked', async () => {
    await start((t) => t.open(untied, 'serial', { serial: serial({ portId: 'id-b', label: 'COM4', hostTied: false, confirmProd: false }) }));
    const p = pane(/^Serial console on COM4, no host/);
    expect(within(p).getAllByText('Serial').length).toBeGreaterThanOrEqual(2);
    expect(within(p).getByText('no env')).toBeInTheDocument();
    expect(within(p).getByText(/No host is tied: the environment is not checked/)).toBeInTheDocument();
    const url = new URL(FakeSocket.all[0].url);
    expect(url.searchParams.has('host')).toBe(false);
    expect(url.searchParams.has('confirm')).toBe(false);
  });

  it('sends BREAK only after the confirmation dialog', async () => {
    await start((t) => t.open(tied, 'serial', { serial: serial() }));
    const sock = FakeSocket.all[0];
    const p = pane(/^Serial console on COM3/);
    expect(within(p).getByRole('button', { name: 'Send BREAK' })).toBeDisabled();
    sock.receive(connected());
    await within(p).findByText('Connected');
    await fireEvent.click(within(p).getByRole('button', { name: 'Send BREAK' }));
    const dialog = await screen.findByRole('dialog', { name: 'Send BREAK to COM3?' });
    expect(dialog).toHaveTextContent(/halts some systems/);
    expect(dialog).toHaveTextContent(/password recovery/);
    // Cancel has the focus, and nothing was sent.
    expect(within(dialog).getByRole('button', { name: 'Cancel' })).toHaveFocus();
    expect(sock.controls().some((c) => c.type === 'break')).toBe(false);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(sock.controls().some((c) => c.type === 'break')).toBe(false);
    expect(screen.queryByRole('dialog')).toBeNull();
    await fireEvent.click(within(p).getByRole('button', { name: 'Send BREAK' }));
    await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Send BREAK' }));
    expect(sock.controls().filter((c) => c.type === 'break')).toEqual([{ type: 'break', confirmed: true }]);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('changes the line settings live, from the fixed lists only', async () => {
    await start((t) => t.open(tied, 'serial', { serial: serial() }));
    const sock = FakeSocket.all[0];
    sock.receive(connected());
    const p = pane(/^Serial console on COM3/);
    await within(p).findByText('Connected');
    await fireEvent.click(within(p).getByRole('button', { name: 'Line settings' }));
    const dialog = await screen.findByRole('dialog', { name: 'Line settings for COM3' });
    await fireEvent.change(within(dialog).getByLabelText('Baud rate'), { target: { value: '9600' } });
    await fireEvent.change(within(dialog).getByLabelText('Parity'), { target: { value: 'odd' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply' }));
    expect(sock.controls().filter((c) => c.type === 'settings')).toEqual([
      { type: 'settings', settings: { baud: 9600, data_bits: 8, parity: 'odd', stop_bits: 1, flow: 'none' } },
    ]);
    expect(await within(p).findByText('9600 8O1')).toBeInTheDocument();
  });

  it('offers no split, broadcast or pop out, and has no stats bar', async () => {
    await start((t) => t.open(tied, 'serial', { serial: serial() }));
    FakeSocket.all[0].receive(connected());
    const p = pane(/^Serial console on COM3/);
    expect(within(p).queryByRole('button', { name: /^Split/ })).toBeNull();
    expect(within(p).queryByRole('button', { name: /^Broadcast/ })).toBeNull();
    expect(within(p).queryByRole('button', { name: /^Move to new window/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Broadcast to/ })).toBeNull();
    await new Promise((r) => setTimeout(r, 0));
    expect(FakeSocket.all[0].controls().some((c) => c.type === 'stats' || c.type === 'group')).toBe(false);
  });

  it('shows why the port ended and reconnects through the workspace', async () => {
    await start((t) => t.open(tied, 'serial', { serial: serial() }));
    const sock = FakeSocket.all[0];
    sock.receive(connected());
    await screen.findByText('Connected');
    sock.end(1000, 'device');
    expect(await screen.findByText('The serial port is gone. Check the cable.')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Reconnect' }));
    expect(reconnect).toHaveBeenCalledTimes(1);
    expect(reconnect.mock.calls[0][0]).toMatchObject({ kind: 'serial', endpoint: 'COM3' });
    // The pane did not reopen by itself: that waits for the workspace.
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('opens the pane again on the new port id from a reconnect', async () => {
    await start((t) => t.open(tied, 'serial', { serial: serial() }));
    const sock = FakeSocket.all[0];
    sock.receive(connected());
    sock.end(1000, 'device');
    const id = tabs.panes[0].id;
    tabs.reconnectSerial(id, serial({ portId: 'id-z', confirmProd: true }), 'prod');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(new URL(FakeSocket.all[1].url).pathname).toBe('/api/workspaces/w1/serial/id-z/terminal');
  });
});
