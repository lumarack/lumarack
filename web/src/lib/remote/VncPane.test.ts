// VNC screens in panes (R0.11), with the real noVNC and a fake server.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import { FakeSocket, stubSockets } from '../terminal/fake-socket.test-util';
import { TerminalTabs } from '../terminal/tabs.svelte';
import Terminals from '../terminal/Terminals.svelte';
import { greeting, serverInit, stubCanvas } from './rfb.test-util';

const target = { workspace: 'w1', hostId: 'h1', hostName: 'kvm-01', environment: 'lab' as const, endpointId: 'e9', endpoint: '127.0.0.1:5900' };

const settings = (env: string): Reply => {
  const unset = { value: null, source: 'default' };
  return {
    status: 200,
    body: {
      settings: {},
      resolved: {
        environment: { value: env, source: 'host' },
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
};

const hostWithPassword: Reply = {
  status: 200,
  body: {
    host: { id: 'h1', folderId: null, name: 'kvm-01', notes: '', tags: { own: [], inherited: { value: [], source: 'default' } } },
    endpoints: [{ id: 'e9', hostId: 'h1', kind: 'vnc', address: '127.0.0.1', port: 5900, via: 'network', credential: 'p9' }],
  },
};

let tabs: TerminalTabs;
let server: ReturnType<typeof fakeServer>;

async function start({ env = 'lab', restored = false, isShortcut = (_: KeyboardEvent) => false as boolean, stored = false } = {}) {
  server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    'GET /api/workspaces/w1/hosts/h1/settings': settings(env),
    ...(stored ? { 'GET /api/workspaces/w1/hosts/h1': hostWithPassword } : {}),
  });
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => false, desktop: () => false })]);
  tabs = new TerminalTabs();
  if (restored) tabs.restore({ pane: { ...target, kind: 'vnc' } }, 'session');
  else tabs.open(target, 'vnc');
  render(Terminals, { props: { tabs, isShortcut, onShowHostKey: () => {} }, context });
}

const region = () => screen.getByRole('region', { name: 'VNC screen of kvm-01' });
const connectedText = (encrypted: boolean, path = 'direct') => JSON.stringify({ type: 'connected', path, encrypted });

async function socket() {
  await waitFor(() => expect(FakeSocket.all.length).toBe(1), { timeout: 5000 });
  return FakeSocket.all[0];
}

async function connect(encrypted = false, path = 'direct') {
  const s = await socket();
  s.receive(connectedText(encrypted, path));
  for (const m of [...greeting, serverInit(640, 480, '<b>desk</b>')]) s.receive(new Uint8Array(m));
  await within(region()).findByText('Connected');
  return s;
}

beforeEach(() => {
  stubSockets();
  stubCanvas();
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('a VNC pane', () => {
  it('connects, shows the environment and warns when not encrypted', async () => {
    await start();
    const s = await connect(false);
    expect(s.url).toMatch(/\/api\/workspaces\/w1\/hosts\/h1\/endpoints\/e9\/vnc$/);
    expect(s.protocols).toContain('lumarack.csrf.csrf-operator');
    const pane = within(region());
    expect(pane.getByText(/This connection is not encrypted/)).toBeInTheDocument();
    expect(pane.getByText(/lab/i)).toBeInTheDocument();
    // The server's name is text, never markup.
    expect(pane.getByText('<b>desk</b>')).toBeInTheDocument();
    expect(pane.getByText(/Alt\+Shift\+Up releases/)).toBeInTheDocument();
    // Binary only, apart from "active".
    expect(s.sent.every((d) => typeof d !== 'string')).toBe(true);
  });

  it('moves out of a split tab with its socket and screen', async () => {
    await start();
    const s = await connect();
    tabs.split(tabs.panes[0].id, 'right', { ...target, hostName: 'kvm-02' }, 'vnc');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    const canvas = region().querySelector('canvas');
    await fireEvent.click(within(region()).getByRole('button', { name: 'Move to own tab: pane on kvm-01' }));
    expect(tabs.tabs).toHaveLength(2);
    expect(region().querySelector('canvas')).toBe(canvas);
    expect(FakeSocket.all).toHaveLength(2);
    expect(s.closedWith).toBeUndefined();
  });

  it('gives no warning on an encrypted path and says which it is', async () => {
    await start();
    await connect(true, 'ssh');
    expect(within(region()).queryByText(/not encrypted/)).not.toBeInTheDocument();
    expect(within(region()).getByText('Through SSH')).toBeInTheDocument();
  });

  it('waits for Connect after a restore, then connects', async () => {
    await start({ restored: true });
    expect(within(region()).getByText(/From your previous session/)).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(0);
    expect(server.calls.map((c) => c.path)).not.toContain('/api/workspaces/w1/hosts/h1/settings');
    await fireEvent.click(within(region()).getByRole('button', { name: 'Connect' }));
    await socket();
  });

  it('asks for the typed host name on a prod host before any socket', async () => {
    await start({ env: 'prod' });
    const dialog = await screen.findByRole('dialog', { name: 'Open VNC on prod host kvm-01?' });
    expect(FakeSocket.all).toHaveLength(0);
    const open = within(dialog).getByRole('button', { name: 'Open VNC' });
    expect(open).toBeDisabled();
    await fireEvent.input(within(dialog).getByLabelText('Type the host name to confirm'), { target: { value: 'kvm-01' } });
    await fireEvent.click(open);
    expect((await socket()).url).toContain('/vnc?confirm=prod');
  });

  it('shows the server’s error and offers to reconnect', async () => {
    await start();
    const s = await socket();
    s.receive(JSON.stringify({ type: 'error', code: 'unreachable', message: 'The host did not answer.' }));
    s.end(1000, 'error');
    expect(await within(region()).findByRole('alert')).toHaveTextContent('The host did not answer.');
    expect(within(region()).getByRole('button', { name: 'Reconnect' })).toBeInTheDocument();
  });

  it('offers the stored password before connecting, and asks the server to use it', async () => {
    await start({ stored: true });
    const use = await screen.findByRole('button', { name: 'Use stored password' });
    expect(FakeSocket.all).toHaveLength(0);
    expect(within(region()).getByText(/first 8 characters/)).toBeInTheDocument();
    await fireEvent.click(use);
    const s = await socket();
    expect(s.url).toMatch(/\/endpoints\/e9\/vnc\?password=stored$/);
    s.receive(JSON.stringify({ type: 'error', code: 'unverified_path', message: 'The stored password is not used here.' }));
    s.end(1000, 'unverified_path');
    expect(await within(region()).findByRole('alert')).toHaveTextContent('The stored password is not used here.');
  });

  it('still takes a typed password where one is stored', async () => {
    await start({ stored: true });
    await fireEvent.click(await screen.findByRole('button', { name: 'Type a password' }));
    expect((await socket()).url).toMatch(/\/vnc$/);
  });

  it('confirms a prod host after the choice, keeping it', async () => {
    await start({ env: 'prod', stored: true });
    await fireEvent.click(await screen.findByRole('button', { name: 'Use stored password' }));
    const dialog = await screen.findByRole('dialog', { name: 'Open VNC on prod host kvm-01?' });
    expect(FakeSocket.all).toHaveLength(0);
    await fireEvent.input(within(dialog).getByLabelText('Type the host name to confirm'), { target: { value: 'kvm-01' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Open VNC' }));
    expect((await socket()).url).toContain('/vnc?confirm=prod&password=stored');
  });

  it('sends a typed password to the viewer only', async () => {
    await start();
    const s = await socket();
    s.receive(connectedText(false));
    s.receive(new TextEncoder().encode('RFB 003.008\n'));
    s.receive(new Uint8Array([1, 2]));
    s.receive(new Uint8Array(16));
    const form = await within(region()).findByRole('form', { name: 'VNC login' });
    expect(within(form).queryByLabelText('User name')).not.toBeInTheDocument();
    // Before anything is typed.
    expect(within(region()).getByText(/This connection is not encrypted/)).toBeInTheDocument();
    const field = within(form).getByLabelText('Password');
    await fireEvent.input(field, { target: { value: 'hunter2' } });
    const before = s.sent.length;
    await fireEvent.click(within(form).getByRole('button', { name: 'Log in' }));
    await waitFor(() => expect(s.sent.length).toBeGreaterThan(before));
    expect(within(region()).queryByRole('form')).not.toBeInTheDocument();
    // DES answer of the challenge, never the password itself.
    expect(JSON.stringify(s.sent.map((d) => [...(d as Uint8Array)].map((c) => String.fromCharCode(c)).join('')))).not.toContain('hunter2');
    expect(server.writes()).toEqual([]);
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain('hunter2');
  });

  it('keeps the clipboard off until it is switched on', async () => {
    await start();
    await connect();
    const pane = within(region());
    expect(pane.queryByLabelText('Remote clipboard')).not.toBeInTheDocument();
    const toggle = pane.getByRole('switch', { name: 'Clipboard' });
    expect(toggle).not.toBeChecked();
    await fireEvent.click(toggle);
    expect(pane.getByLabelText('Remote clipboard')).toHaveValue('');
    await fireEvent.click(toggle);
    expect(pane.queryByLabelText('Remote clipboard')).not.toBeInTheDocument();
  });

  it('hands the app’s shortcuts on and releases the keyboard with Alt+Shift+Up', async () => {
    const isShortcut = (e: KeyboardEvent) => e.altKey && e.shiftKey && e.code === 'KeyT';
    await start({ isShortcut });
    const s = await connect();
    const canvas = region().querySelector('canvas')!;
    const seen = vi.fn();
    window.addEventListener('keydown', seen);
    canvas.focus();
    const before = s.sent.length;
    await fireEvent.keyDown(canvas, { code: 'KeyT', key: 'T', altKey: true, shiftKey: true });
    expect(seen).toHaveBeenCalledTimes(1);
    expect(s.sent.length).toBe(before);
    await fireEvent.keyDown(canvas, { code: 'ArrowUp', key: 'ArrowUp', altKey: true, shiftKey: true });
    expect(document.activeElement?.tagName).toBe('BUTTON');
    window.removeEventListener('keydown', seen);
  });

  it('tells the server the user is active, on the user’s input', async () => {
    await start();
    const s = await connect();
    await fireEvent.pointerDown(region().querySelector('canvas')!);
    expect(s.controls()).toEqual([{ type: 'active' }]);
  });

  it('closes its socket with the pane', async () => {
    await start();
    const s = await connect();
    tabs.closePane(tabs.panes[0].id);
    await waitFor(() => expect(s.closedWith).toBe(1000));
  });
});
