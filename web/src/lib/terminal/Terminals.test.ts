import { createEvent, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { shellContext } from '../shell';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import Workspace from '../workspace/Workspace.svelte';
import { itemNames } from '../menu.test-util';
import { FakeSocket, stubSockets } from './fake-socket.test-util';

const nav = vi.hoisted(() => ({ replaceState: vi.fn(), pushState: vi.fn() }));
vi.mock('$app/navigation', () => nav);

/** xterm itself needs WebGL; these tests drive a stand-in with the same surface. */
interface FakeXterm {
  written: Uint8Array[];
  data?: (d: string) => void;
  key?: (e: KeyboardEvent) => boolean;
  /** The font size it was created with, then set by the pane's zoom. */
  size: number;
  dispose: () => void;
  setHighlighting: ReturnType<typeof vi.fn>;
  lineFeed?: () => void;
  directory?: (path: string) => void;
  selected: string;
  mouseReporting: boolean;
  /** What the screen shows after the prompt. */
  screen: string;
}
const xt = vi.hoisted(() => ({ all: [] as FakeXterm[], webgl: true }));
vi.mock('./xterm', () => ({
  webglSupported: () => xt.webgl,
  createXterm: async (_el: HTMLElement, size: number) => {
    const t = {
      size,
      setFontSize(n: number) {
        t.size = n;
      },
      written: [] as Uint8Array[],
      data: undefined as ((d: string) => void) | undefined,
      key: undefined as ((e: KeyboardEvent) => boolean) | undefined,
      write(d: Uint8Array) {
        t.written.push(d);
      },
      onData(f: (d: string) => void) {
        t.data = f;
      },
      onBinary() {},
      directory: undefined as ((path: string) => void) | undefined,
      onDirectory(f: (path: string) => void) {
        t.directory = f;
      },
      setOptions() {},
      onBell() {},
      selected: '',
      selection: () => t.selected,
      mouseReporting: false,
      search: () => [],
      showMatch() {},
      onLink() {},
      screen: '',
      lineFeed: undefined as (() => void) | undefined,
      onLineFeed(f: () => void) {
        t.lineFeed = f;
      },
      altScreen: () => false,
      mark: () => ({ read: () => ({ before: '$ ', previous: '', after: t.screen, following: [] }), dispose() {} }),
      onKey(f: (e: KeyboardEvent) => boolean) {
        t.key = f;
      },
      paste(text: string) {
        t.data?.(text);
      },
      fit() {},
      cols: 80,
      rows: 24,
      onResize() {},
      onLost() {},
      focus() {},
      dispose: vi.fn(),
      setHighlightRules: vi.fn(),
      setHighlighting: vi.fn(),
    };
    xt.all.push(t);
    return t;
  },
}));

const ws = '/api/workspaces/w1';
const host = (id: string, name: string, env: string) => ({
  id,
  folderId: 'f1',
  name,
  environment: { value: env, source: 'folder' },
  tags: { own: [], inherited: { value: [], source: 'default' } },
});
const unset = { value: null, source: 'default' };
const settings = (env: string, font: number | null = null): Reply => ({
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
      terminal_font_size: font === null ? unset : { value: font, source: 'folder', folderId: 'f1', path: ['Frankfurt'] },
      default_tags: unset,
      host_stats: unset,
      shell_prompt: unset,
      bmc_actions: unset,
    },
  },
});
const detail = (id: string, name: string, env: string, ep: string, address: string): Reply => ({
  status: 200,
  body: {
    host: { ...host(id, name, env), notes: '' },
    endpoints: [{ id: ep, hostId: id, kind: 'ssh', address, port: 22, driver: '' }],
  },
});
const hostKey = (id: string, name: string, ep: string): Reply => ({
  status: 200,
  body: {
    hostId: id,
    hostName: name,
    endpointId: ep,
    address: '10.0.0.5',
    port: 22,
    state: 'none',
    pinned: null,
    pending: null,
    sshProfile: null,
    sshUser: '',
    jumpChain: [],
    jumpChainRefused: false,
    chainChanged: false,
  },
});

/** The fake server's routes; a test may change a reply after start. */
let routes: Record<string, Reply | Reply[]> = {};
let server: ReturnType<typeof fakeServer>;

async function start(
  role = 'operator',
  { treeEnv = 'prod', h1Env = 'prod', onUnauthorized = () => {}, desktop = false, more = {} as Record<string, Reply | Reply[]> } = {},
) {
  history.replaceState(null, '', '/?w=w1&host=h1');
  server = fakeServer((routes = {
    'GET /api/session': [{ status: 200, body: operator }, { status: 401, body: { error: 'no session' } }],
    'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', color: '', role }] } },
    [`GET ${ws}/folders`]: { status: 200, body: { folders: [{ id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 }] } },
    [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
    [`GET ${ws}/hosts?folder=f1&limit=500`]: {
      status: 200,
      body: { hosts: [host('h1', 'db-01', treeEnv), host('h3', 'lab-01', 'lab'), host('h4', 'multi-01', 'lab')], next: null },
    },
    [`GET ${ws}/hosts?unfiled=true&limit=500`]: { status: 200, body: { hosts: [], next: null } },
    [`GET ${ws}/hosts/h1`]: detail('h1', 'db-01', 'prod', 'e1', '10.0.0.5'),
    [`GET ${ws}/hosts/h1/settings`]: settings(h1Env),
    [`GET ${ws}/hosts/h1/endpoints/e1/host-key`]: hostKey('h1', 'db-01', 'e1'),
    [`GET ${ws}/hosts/h3`]: detail('h3', 'lab-01', 'lab', 'e3', '10.0.3.5'),
    [`GET ${ws}/hosts/h3/settings`]: settings('lab'),
    [`GET ${ws}/hosts/h3/endpoints/e3/host-key`]: hostKey('h3', 'lab-01', 'e3'),
    [`GET ${ws}/hosts/h4`]: {
      status: 200,
      body: {
        host: { ...host('h4', 'multi-01', 'lab'), notes: '' },
        endpoints: [22, 2222].map((port) => ({ id: `e${port}`, hostId: 'h4', kind: 'ssh', address: '10.0.4.5', port, driver: '' })),
      },
    },
    [`GET ${ws}/hosts/h4/settings`]: settings('lab'),
    [`GET ${ws}/layouts`]: { status: 200, body: { layouts: [] } },
    ...more,
  }));
  const api = new Api(onUnauthorized);
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api)]);
  if (desktop) for (const [k, v] of shellContext({ logout: () => {}, instanceAdmin: () => true, desktop: () => true })) context.set(k, v);
  render(Workspace, { context });
  await within(aside()).findByText('10.0.0.5:22');
}

const aside = () => screen.getByRole('complementary', { name: 'Detail' });
const pane = (name: string) =>
  screen.getByRole('region', { name: (n: string) => n === `Terminal on ${name}` || n === `Terminal on ${name}, recorded` });
const bar = () => screen.getByRole('list', { name: 'Terminals' });

/** Opens a terminal from the detail panel and waits for its socket. */
async function openFromDetail(address: string) {
  const n = FakeSocket.all.length;
  await fireEvent.click(within(aside()).getByRole('button', { name: `Open terminal on ${address}:22` }));
  await waitFor(() => expect(FakeSocket.all).toHaveLength(n + 1));
  return FakeSocket.all[n];
}

/** Selects lab-01 without opening it: Space only selects. */
async function selectLab() {
  const row = screen.getByRole('treeitem', { name: /lab-01/ });
  row.focus();
  await fireEvent.keyDown(row, { key: ' ' });
  await within(aside()).findByText('10.0.3.5:22');
}

function paste(name: string, text: string) {
  // Aimed at a child, as at xterm's textarea: the capture listener on .screen takes it first.
  const el = pane(name).querySelector('.screen')!.appendChild(document.createElement('textarea'));
  const ev = new Event('paste', { bubbles: true, cancelable: true });
  Object.defineProperty(ev, 'clipboardData', { value: { getData: () => text } });
  el.dispatchEvent(ev);
}

const shortcut = (code: string) => fireEvent.keyDown(window, { code, altKey: true, shiftKey: true });

beforeEach(() => {
  stubSockets();
  xt.all = [];
  xt.webgl = true;
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      disconnect() {}
    },
  );
});
afterEach(() => vi.unstubAllGlobals());

describe('terminal tabs', () => {
  it('opens prod and lab hosts in two tabs, each showing its environment', async () => {
    await start();
    const prod = await openFromDetail('10.0.0.5');
    expect(prod.url).toContain('/api/workspaces/w1/hosts/h1/endpoints/e1/terminal?cols=80&rows=24');
    await selectLab();
    const lab = await openFromDetail('10.0.3.5');
    expect(lab.url).toContain('/hosts/h3/endpoints/e3/terminal');

    const tabs = within(bar()).getAllByRole('listitem');
    expect(tabs).toHaveLength(2);
    expect(tabs[0]).toHaveClass('lr-tab--prod');
    expect(within(tabs[0]).getByText('prod')).toHaveClass('lr-env--prod');
    expect(tabs[1]).toHaveClass('lr-tab--lab');
    expect(within(tabs[1]).getByText('lab')).toHaveClass('lr-env--lab');
    // Each pane repeats the host, the word and the edge.
    expect(within(pane('db-01')).getByText('prod')).toHaveClass('lr-env--prod');
    expect(pane('db-01').querySelector('header')).toHaveClass('edge-prod');
    expect(within(pane('lab-01')).getByText('lab')).toHaveClass('lr-env--lab');
    // The new tab is in front; the other keeps running behind it.
    expect(within(tabs[1]).getByRole('button', { name: /^lab-01/ })).toHaveAttribute('aria-current', 'true');
    expect(pane('db-01')).toHaveClass('hidden');
    expect(prod.closedWith).toBeUndefined();

    prod.receive('{"type":"connected"}');
    await screen.findAllByText('Connected');
    prod.receive(new TextEncoder().encode('ok'));
    expect(new TextDecoder().decode(xt.all[0].written[0])).toBe('ok');
  });

  it("uses the host's terminal font size, and A- and A+ zoom only this pane (U1)", async () => {
    await start();
    routes[`GET ${ws}/hosts/h1/settings`] = settings('prod', 18);
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    await screen.findAllByText('Connected');
    expect(xt.all[0].size).toBe(18);
    await fireEvent.click(within(pane('db-01')).getByRole('button', { name: 'Larger text in this pane (18)' }));
    expect(xt.all[0].size).toBe(19);
    await fireEvent.click(within(pane('db-01')).getByRole('button', { name: 'Smaller text in this pane (19)' }));
    await fireEvent.click(within(pane('db-01')).getByRole('button', { name: 'Smaller text in this pane (18)' }));
    expect(xt.all[0].size).toBe(17);
    // A host that sets nothing opens at the default.
    await selectLab();
    await openFromDetail('10.0.3.5');
    await waitFor(() => expect(xt.all).toHaveLength(2));
    expect(xt.all[1].size).toBe(14);
  });

  it('turns keyword highlighting off and on in one pane only (T9.6)', async () => {
    await start();
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    await screen.findAllByText('Connected');
    const toggle = within(pane('db-01')).getByRole('button', { name: 'Highlight keywords in this pane' });
    expect(toggle).toHaveAttribute('aria-pressed', 'true');
    await waitFor(() => expect(xt.all[0].setHighlighting).toHaveBeenLastCalledWith(true));
    await fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    expect(xt.all[0].setHighlighting).toHaveBeenLastCalledWith(false);
    await fireEvent.click(toggle);
    expect(xt.all[0].setHighlighting).toHaveBeenLastCalledWith(true);
  });

  it('says Recording in the pane and its tab when the server records the terminal (T8.D3)', async () => {
    await start();
    const sock = await openFromDetail('10.0.0.5');
    expect(within(pane('db-01')).queryByText('Recording')).not.toBeInTheDocument();
    sock.receive('{"type":"connected","recording":true}');
    expect(await within(pane('db-01')).findByText('Recording')).toBeInTheDocument();
    expect(within(bar()).getByText('Recording')).toBeInTheDocument();
    expect(within(bar()).getByTitle('Recording')).toHaveTextContent('R');
    expect(within(bar()).getByRole('button', { name: /^db-01.*Recording/ })).toBeInTheDocument();
    expect(pane('db-01')).toHaveAccessibleName('Terminal on db-01, recorded');
  });

  it('shows no Recording label when the server does not record, and explains a recording refusal', async () => {
    await start();
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    await screen.findAllByText('Connected');
    expect(screen.queryByText('Recording')).not.toBeInTheDocument();
    sock.end(1000, 'recording_failed');
    expect(await within(pane('db-01')).findByRole('alert')).toHaveTextContent(/recording stopped/);
  });

  it('shows a refused host key as text, with no shell, and leads to the key', async () => {
    await start();
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"error","code":"host_key_unconfirmed","message":"Not confirmed <b>bold</b>"}');
    sock.end(4001, 'host_key_unconfirmed');
    const alert = await within(pane('db-01')).findByRole('alert');
    expect(alert).toHaveTextContent('Not confirmed <b>bold</b>');
    expect(alert.querySelector('b')).toBeNull();
    sock.receive(new TextEncoder().encode('$ '));
    expect(xt.all[0].written).toHaveLength(0);

    await fireEvent.click(within(pane('db-01')).getByRole('button', { name: 'Show host key' }));
    await waitFor(() => expect(document.activeElement).toBe(document.getElementById('hostkey-e1')));

    await fireEvent.click(within(pane('db-01')).getByRole('button', { name: 'Reconnect' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
  });

  it('gives a viewer no Open terminal action', async () => {
    await start('viewer');
    expect(within(aside()).queryByRole('button', { name: /Open terminal/ })).not.toBeInTheDocument();
    await shortcut('KeyT');
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(await screen.findByRole('option', { name: /Switch to (light|dark) theme/ })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /Open terminal/ })).not.toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(0);
  });

  it('opens a terminal on desktop with a single-use socket ticket as a subprotocol (T8.D2)', async () => {
    const ticket = 'T'.repeat(43);
    await start('operator', { desktop: true });
    routes['POST /api/desktop/socket-ticket'] = { status: 200, body: { ticket } };
    const s = await openFromDetail('10.0.0.5');
    expect(s.protocols).toEqual(['lumarack.terminal.v1', expect.stringMatching(/^lumarack\.csrf\./), `lumarack.desktop.${ticket}`]);
    expect(String(s.url)).not.toContain(ticket);
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(await screen.findByRole('option', { name: /Lock \(seal the vault\)/ })).toBeInTheDocument();
  });

  it('opens no socket on desktop when the ticket is refused', async () => {
    await start('operator', { desktop: true });
    routes['POST /api/desktop/socket-ticket'] = { status: 429, body: { error: 'Too many.' } };
    await fireEvent.click(within(aside()).getByRole('button', { name: 'Open terminal on 10.0.0.5:22' }));
    expect(await within(pane('db-01')).findByRole('alert')).toHaveTextContent('could not be opened');
    expect(FakeSocket.all).toHaveLength(0);
  });

  it('opens a terminal from the palette and by shortcut, and switches and closes tabs by keyboard', async () => {
    // The tree's row is stale (staging); the tabs take the environment the detail panel resolved.
    await start('operator', { treeEnv: 'staging' });
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await fireEvent.click(await screen.findByRole('option', { name: /Open terminal on db-01/ }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    await shortcut('KeyT');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));

    expect(within(bar()).getAllByRole('listitem').map((li) => li.className)).toEqual([expect.stringContaining('lr-tab--prod'), expect.stringContaining('lr-tab--prod')]);
    const picks = () => within(bar()).getAllByRole('button', { name: /^db-01/ });
    expect(picks()[1]).toHaveAttribute('aria-current', 'true');
    await shortcut('ArrowRight');
    expect(picks()[0]).toHaveAttribute('aria-current', 'true');
    await shortcut('ArrowUp');
    expect(document.activeElement).toBe(picks()[0]);
    // Shortcuts pass through xterm to the page; other keys count as activity.
    expect(xt.all[0].key!(new KeyboardEvent('keydown', { code: 'KeyW', altKey: true, shiftKey: true }))).toBe(false);

    await shortcut('KeyW');
    expect(FakeSocket.all[0].closedWith).toBe(1000);
    await fireEvent.click(within(bar()).getByRole('button', { name: 'Close terminal on db-01' }));
    expect(FakeSocket.all[1].closedWith).toBe(1000);
    expect(await screen.findByRole('heading', { name: 'No host open' })).toBeInTheDocument();
  });

  it('reports activity from keys and pastes, chunks large pastes, and asks before a multi-line paste on prod', async () => {
    await start();
    const prod = await openFromDetail('10.0.0.5');
    prod.receive('{"type":"connected"}');
    await within(pane('db-01')).findByText('Connected');

    xt.all[0].data!('\x1b[?1;2c');
    expect(prod.controls().filter((m) => m.type !== 'stats')).toEqual([]);
    expect(xt.all[0].key!(new KeyboardEvent('keydown', { key: 'a' }))).toBe(true);
    expect(prod.controls().filter((m) => m.type !== 'stats')).toEqual([{ type: 'active' }]);

    paste('db-01', 'uptime');
    expect(prod.input()).toBe('\x1b[?1;2cuptime');
    paste('db-01', 'rm -rf /tmp/x\nreboot\n');
    const dialog = await screen.findByRole('dialog', { name: 'Paste into prod host db-01?' });
    expect(dialog).toHaveTextContent('2 lines');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(prod.input()).toBe('\x1b[?1;2cuptime');
    paste('db-01', 'a\nb');
    await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Paste' }));
    expect(prod.input()).toBe('\x1b[?1;2cuptimea\nb');

    await selectLab();
    const lab = await openFromDetail('10.0.3.5');
    lab.receive('{"type":"connected"}');
    await within(pane('lab-01')).findByText('Connected');
    const big = 'echo x\n'.repeat(10_000);
    paste('lab-01', big);
    // More than one line asks on every host (R0.10, T101).
    await fireEvent.click(within(await screen.findByRole('dialog', { name: 'Paste into lab-01?' })).getByRole('button', { name: 'Paste' }));
    expect(lab.sent.filter((d) => typeof d !== 'string')).toHaveLength(3);
    expect(lab.input()).toBe(big);
  });

  it('drops escapes from pastes, asks on prod for any control character, and refuses huge pastes', async () => {
    await start();
    const prod = await openFromDetail('10.0.0.5');
    prod.receive('{"type":"connected"}');
    await within(pane('db-01')).findByText('Connected');
    // Ctrl-O runs the line in bash; it must not slip past the confirmation.
    paste('db-01', 'rm -rf /srv/x\x0f');
    await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Cancel' }));
    // No way out of bracketed paste: ESC and C1 controls are dropped.
    paste('db-01', 'x\x1b[201~y\x9b201~');
    expect(prod.input()).toBe('x[201~y201~');
    paste('db-01', 'y'.repeat((1 << 20) + 1));
    expect(await within(pane('db-01')).findByRole('alert')).toHaveTextContent('larger than 1 MiB');
    expect(prod.input()).toBe('x[201~y201~');
  });

  it('checks an edited paste again: escapes dropped, the size cap, and Enter pastes nothing', async () => {
    await start();
    const prod = await openFromDetail('10.0.0.5');
    prod.receive('{"type":"connected"}');
    await within(pane('db-01')).findByText('Connected');
    const edit = async (value: string) => {
      paste('db-01', 'a\nb');
      const dialog = await screen.findByRole('dialog', { name: 'Paste into prod host db-01?' });
      const box = within(dialog).getByRole('textbox');
      await fireEvent.input(box, { target: { value } });
      await fireEvent.keyDown(box, { key: 'Enter', ctrlKey: true });
      expect(screen.getByRole('dialog')).toBeInTheDocument();
      await fireEvent.click(within(dialog).getByRole('button', { name: 'Paste' }));
      expect(screen.queryByRole('dialog')).toBeNull();
    };
    await edit('y'.repeat((1 << 20) + 1));
    expect(await within(pane('db-01')).findByRole('alert')).toHaveTextContent('larger than 1 MiB');
    expect(prod.input()).toBe('');
    await edit('x\x1b[201~y\x9bz');
    expect(prod.input()).toBe('x[201~yz');
  });

  it('binds a waiting paste to the session it was asked for', async () => {
    await start();
    const prod = await openFromDetail('10.0.0.5');
    prod.receive('{"type":"connected"}');
    await within(pane('db-01')).findByText('Connected');
    paste('db-01', 'a\nb');
    await screen.findByRole('dialog', { name: 'Paste into prod host db-01?' });
    prod.end(1006, '');
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(prod.input()).toBe('');
  });

  it('returns to sign-in when the server ends the terminal with the login', async () => {
    const onUnauthorized = vi.fn();
    await start('operator', { onUnauthorized });
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    sock.end(1000, 'session_ended');
    await waitFor(() => expect(onUnauthorized).toHaveBeenCalled());
  });

  it('shows why without WebGL and opens no socket', async () => {
    xt.webgl = false;
    await start();
    await fireEvent.click(within(aside()).getByRole('button', { name: 'Open terminal on 10.0.0.5:22' }));
    expect(await within(pane('db-01')).findByRole('alert')).toHaveTextContent('WebGL 2');
    expect(FakeSocket.all).toHaveLength(0);
  });
});

const panes = (name: string) => screen.getAllByRole('region', { name: `Terminal on ${name}` });
const slot = (el: HTMLElement) => el.parentElement!;
const focusedIndex = (name: string) => panes(name).findIndex((p) => p.querySelector('header')!.classList.contains('focused'));

/** Drags from onto a pane's slot and drops it, near (x, y) of a 100×100 box; true if the slot took it. */
async function dragOnto(from: HTMLElement | null, onto: HTMLElement, at?: { x: number; y: number }, types: string[] = []) {
  const dataTransfer = { types, setData: (t: string) => types.push(t), effectAllowed: '', dropEffect: '' };
  onto.getBoundingClientRect = () => ({ left: 0, top: 0, width: 100, height: 100, right: 100, bottom: 100, x: 0, y: 0, toJSON: () => '' });
  const ev = (make: typeof createEvent.dragOver) => {
    const e = make(onto, { dataTransfer });
    if (at) Object.defineProperties(e, { clientX: { value: at.x }, clientY: { value: at.y } });
    return e;
  };
  if (from) await fireEvent.dragStart(from, { dataTransfer });
  const allowed = await fireEvent(onto, ev(createEvent.dragOver));
  await fireEvent(onto, ev(createEvent.drop));
  if (from) await fireEvent.dragEnd(from, { dataTransfer });
  return !allowed;
}

describe('split panes', () => {
  it('splits a tab onto a host from another environment; closing one pane leaves the other connected', async () => {
    await start();
    const prod = await openFromDetail('10.0.0.5');
    prod.receive('{"type":"connected"}');
    await within(pane('db-01')).findByText('Connected');

    expect(await dragOnto(screen.getByRole('treeitem', { name: /lab-01/ }), slot(pane('db-01')))).toBe(true);
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    const lab = FakeSocket.all[1];
    expect(lab.url).toContain('/hosts/h3/endpoints/e3/terminal');
    lab.receive('{"type":"connected"}');

    // One tab with both words and the prod edge; each pane its own host, word and edge.
    const tabs = within(bar()).getAllByRole('listitem');
    expect(tabs).toHaveLength(1);
    expect(tabs[0]).toHaveClass('lr-tab--prod');
    expect(within(tabs[0]).getByText('prod')).toHaveClass('lr-env--prod');
    expect(within(tabs[0]).getByText('lab')).toHaveClass('lr-env--lab');
    expect(within(pane('db-01')).getByText('prod')).toHaveClass('lr-env--prod');
    expect(pane('db-01').querySelector('header')).toHaveClass('edge-prod');
    expect(within(pane('lab-01')).getByText('lab')).toHaveClass('lr-env--lab');
    expect(pane('lab-01').querySelector('header')).toHaveClass('edge-lab');
    // The new pane is to the right and takes the focus.
    expect(slot(pane('lab-01')).style.getPropertyValue('--x')).toBe('0.5');
    expect(pane('lab-01').querySelector('header')).toHaveClass('focused');

    await fireEvent.click(within(pane('db-01')).getByRole('button', { name: 'Close pane on db-01' }));
    expect(prod.closedWith).toBe(1000);
    expect(lab.closedWith).toBeUndefined();
    expect(screen.queryByRole('region', { name: 'Terminal on db-01' })).not.toBeInTheDocument();
    expect(within(pane('lab-01')).getByText('Connected')).toBeInTheDocument();
    expect(within(bar()).getByRole('listitem')).toHaveClass('lr-tab--lab');
    expect(slot(pane('lab-01')).style.getPropertyValue('--w')).toBe('1');
    expect(within(pane('lab-01')).queryByRole('button', { name: /Close pane/ })).not.toBeInTheDocument();
  });

  it('splits, moves the focus, resizes and closes panes by keyboard, up to eight panes', async () => {
    await start();
    const first = await openFromDetail('10.0.0.5');
    await shortcut('Equal');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(FakeSocket.all[1].url).toContain('/hosts/h1/endpoints/e1/terminal');
    expect(focusedIndex('db-01')).toBe(1);
    await shortcut('BracketRight');
    expect(focusedIndex('db-01')).toBe(0);
    await shortcut('Minus');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(3));
    expect(focusedIndex('db-01')).toBe(2);
    expect(slot(panes('db-01')[2]).style.getPropertyValue('--y')).toBe('0.5');
    await shortcut('BracketLeft');
    expect(focusedIndex('db-01')).toBe(0);
    await fireEvent.click(within(panes('db-01')[0]).getByRole('button', { name: 'Split right: terminal on db-01' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(4));
    for (let n = 5; n <= 8; n++) {
      await fireEvent.click(within(panes('db-01')[0]).getByRole('button', { name: 'Split right: terminal on db-01' }));
      await waitFor(() => expect(FakeSocket.all).toHaveLength(n));
    }
    // At eight panes, no split by button or shortcut.
    expect(screen.queryAllByRole('button', { name: /^Split/ })).toHaveLength(0);
    await shortcut('Equal');
    expect(FakeSocket.all).toHaveLength(8);

    const slider = screen.getAllByRole('slider', { name: 'Resize panes side by side' })[0];
    expect(slider).toHaveValue('50');
    await fireEvent.keyDown(slider, { key: 'ArrowRight' });
    expect(slider).toHaveValue('55');
    await fireEvent.keyDown(slider, { key: 'End' });
    expect(slider).toHaveValue('80');
    expect(screen.getByRole('slider', { name: 'Resize panes above and below' })).toHaveValue('50');

    // Alt+Shift+W closes the focused pane only.
    const focused = FakeSocket.all[7];
    await shortcut('KeyW');
    expect(focused.closedWith).toBe(1000);
    expect(FakeSocket.all.filter((s) => s.closedWith !== undefined)).toEqual([focused]);
    expect(panes('db-01')).toHaveLength(7);
    expect(screen.getAllByRole('button', { name: /^Split right/ })).toHaveLength(7);
    expect(first.closedWith).toBeUndefined();
  });

  it('moves a one-pane tab onto a pane edge without reconnecting', async () => {
    await start();
    const prod = await openFromDetail('10.0.0.5');
    await selectLab();
    await openFromDetail('10.0.3.5');
    const pick = within(bar()).getByRole('button', { name: /^db-01/ });
    expect(pick).toHaveAttribute('draggable', 'true');

    expect(await dragOnto(pick, slot(pane('lab-01')), { x: 50, y: 95 })).toBe(true);
    expect(FakeSocket.all).toHaveLength(2);
    expect(prod.closedWith).toBeUndefined();
    expect(within(bar()).getAllByRole('listitem')).toHaveLength(1);
    expect(slot(pane('db-01')).style.getPropertyValue('--y')).toBe('0.5');
    expect(slot(pane('db-01'))).not.toHaveClass('hidden');
    expect(slot(pane('lab-01'))).not.toHaveClass('hidden');
    // A split tab does not drag.
    expect(within(bar()).getByRole('button', { name: /^lab-01, db-01/ })).not.toHaveAttribute('draggable');
    // The moved prod pane still asks before a multi-line paste.
    prod.receive('{"type":"connected"}');
    await within(pane('db-01')).findByText('Connected');
    paste('db-01', 'a\nb');
    expect(await screen.findByRole('dialog', { name: 'Paste into prod host db-01?' })).toBeInTheDocument();
  });

  it('takes no drop from outside the app', async () => {
    await start();
    await openFromDetail('10.0.0.5');
    // A file from another window, and a page that fakes the tab type, with no drag started here.
    expect(await dragOnto(null, slot(pane('db-01')), undefined, ['Files'])).toBe(false);
    expect(await dragOnto(null, slot(pane('db-01')), undefined, ['application/x-lumarack-tab'])).toBe(false);
    expect(await dragOnto(null, slot(pane('db-01')), undefined, ['application/x-lumarack-row'])).toBe(false);
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('opens a dropped host with the environment the server resolves, not the tree row', async () => {
    await start('operator', { treeEnv: 'staging' });
    await selectLab();
    await openFromDetail('10.0.3.5');
    expect(await dragOnto(screen.getByRole('treeitem', { name: /db-01/ }), slot(pane('lab-01')))).toBe(true);
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(within(pane('db-01')).getByText('prod')).toHaveClass('lr-env--prod');
    expect(within(bar()).getByRole('listitem')).toHaveClass('lr-tab--prod');
  });

  it('splits with the environment the server resolves now, on every pane of that host', async () => {
    await start('operator', { h1Env: 'staging' });
    await openFromDetail('10.0.0.5');
    expect(within(pane('db-01')).getByText('staging')).toBeInTheDocument();
    // The host has become prod since the pane opened.
    routes[`GET ${ws}/hosts/h1/settings`] = settings('prod');
    await fireEvent.click(within(pane('db-01')).getByRole('button', { name: 'Split right: terminal on db-01' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    for (const p of panes('db-01')) expect(p.querySelector('header')).toHaveClass('edge-prod');
    FakeSocket.all[1].receive('{"type":"connected"}');
    await within(panes('db-01')[1]).findByText('Connected');
    const el = panes('db-01')[1].querySelector('.screen')!.appendChild(document.createElement('textarea'));
    const ev = new Event('paste', { bubbles: true, cancelable: true });
    Object.defineProperty(ev, 'clipboardData', { value: { getData: () => 'a\nb' } });
    el.dispatchEvent(ev);
    expect(await screen.findByRole('dialog', { name: 'Paste into prod host db-01?' })).toBeInTheDocument();
  });

  it('opens the selected host beside the focused pane from the palette', async () => {
    await start();
    await openFromDetail('10.0.0.5');
    await selectLab();
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await fireEvent.click(await screen.findByRole('option', { name: 'Open terminal on lab-01 beside db-01' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(within(bar()).getAllByRole('listitem')).toHaveLength(1);
    expect(within(pane('lab-01')).getByText('lab')).toHaveClass('lr-env--lab');
  });

  it('moves a split pane back to its own tab from the palette (R0.14 A7)', async () => {
    await start();
    await openFromDetail('10.0.0.5');
    await fireEvent.click(within(pane('db-01')).getByRole('button', { name: 'Split right: terminal on db-01' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await fireEvent.click(await screen.findByRole('option', { name: 'Unsplit all' }));
    await waitFor(() => expect(within(bar()).getAllByRole('listitem')).toHaveLength(2));
    expect(FakeSocket.all).toHaveLength(2);
    expect(FakeSocket.all.map((s) => s.closedWith)).toEqual([undefined, undefined]);
  });

  it('keeps refusals, activity and Reconnect to their own pane', async () => {
    await start();
    const one = await openFromDetail('10.0.0.5');
    one.receive('{"type":"connected"}');
    await fireEvent.click(within(pane('db-01')).getByRole('button', { name: 'Split right: terminal on db-01' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    const two = FakeSocket.all[1];
    two.receive('{"type":"error","code":"limit","message":"You have too many open terminals."}');
    two.end(4001, 'limit');
    expect(await within(panes('db-01')[1]).findByRole('alert')).toHaveTextContent('too many open terminals');
    expect(within(panes('db-01')[0]).getByText('Connected')).toBeInTheDocument();
    expect(one.closedWith).toBeUndefined();

    expect(xt.all[0].key!(new KeyboardEvent('keydown', { key: 'a' }))).toBe(true);
    expect(one.controls().filter((m) => m.type !== 'stats')).toEqual([{ type: 'active' }]);
    expect(two.sent).toEqual([]);

    await fireEvent.click(within(panes('db-01')[1]).getByRole('button', { name: 'Reconnect' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(3));
    expect(one.closedWith).toBeUndefined();
    expect(panes('db-01')).toHaveLength(2);
  });

  it('opens a dropped host only when it has one SSH endpoint', async () => {
    await start();
    await openFromDetail('10.0.0.5');
    await dragOnto(screen.getByRole('treeitem', { name: /multi-01/ }), slot(pane('db-01')));
    expect(await screen.findByRole('alert')).toHaveTextContent('multi-01 has several SSH endpoints');
    expect(FakeSocket.all).toHaveLength(1);
    expect(panes('db-01')).toHaveLength(1);
  });
});

describe('host statistics bar (T9.1)', () => {
  const statsBar = () => screen.getByRole('region', { name: /^Host statistics/ });
  const statsSent = (s: FakeSocket) => s.controls().filter((m) => m.type === 'stats');

  beforeEach(() => {
    localStorage.removeItem('lumarack-stats-bar');
    localStorage.removeItem('lumarack-stats-hidden');
  });

  it('is one compact line until the user makes it larger, and remembers it', async () => {
    await start();
    await openFromDetail('10.0.0.5');
    expect(statsBar()).toHaveClass('compact');
    await fireEvent.click(within(statsBar()).getByRole('button', { name: 'Make the statistics bar larger' }));
    expect(statsBar()).not.toHaveClass('compact');
    expect(localStorage.getItem('lumarack-stats-size')).toBe('comfortable');
    await fireEvent.click(within(statsBar()).getByRole('button', { name: 'Make the statistics bar one compact line' }));
    expect(localStorage.getItem('lumarack-stats-size')).toBeNull();
  });

  it('says high and critical in words, and opens a detail view that chooses what the bar shows', async () => {
    await start();
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    await waitFor(() => expect(statsSent(sock)).toHaveLength(1));
    sock.receive('{"type":"stats","cpu":85,"mem_total":100,"mem_used":95,"disk_total":100,"disk_used":10,"rx":500,"tx":2048}');
    const group = (name: string) => within(statsBar()).queryByRole('group', { name });
    await waitFor(() => expect(group('CPU')).toHaveTextContent('High'));
    expect(group('Memory')).toHaveTextContent('Critical');
    expect(group('Disk')).not.toHaveTextContent(/High|Critical/);
    expect(group('Network')).toHaveTextContent(/Received\s*500 B\/s.*Sent\s*2 KiB\/s/);

    await fireEvent.click(within(statsBar()).getByRole('button', { name: 'Show statistics details for db-01' }));
    const dialog = screen.getByRole('dialog', { name: 'Statistics of db-01' });
    expect(within(dialog).getByRole('img', { name: /^CPU over the last 1 sample/ })).toBeInTheDocument();
    expect(within(dialog).getByRole('img', { name: /^Sent over the last/ })).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole('checkbox', { name: 'CPU' }));
    expect(group('CPU')).toBeNull();
    expect(localStorage.getItem('lumarack-stats-hidden')).toBe('["cpu"]');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Close dialog' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('follows the focused pane, turns off on a hidden page, and keeps its place per device', async () => {
    await start();
    const first = await openFromDetail('10.0.0.5');
    first.receive('{"type":"connected"}');
    await waitFor(() => expect(statsSent(first)).toEqual([{ type: 'stats', on: true }]));
    expect(within(statsBar()).getByText('db-01')).toBeInTheDocument();
    expect(within(statsBar()).getByText('prod')).toHaveClass('lr-env--prod');
    first.receive('{"type":"stats","cpu":42,"mem_total":8000,"mem_used":6000,"disk_total":1000,"disk_used":400,"load":[0.25,0.5,1],"uptime":3600}');
    const group = (name: string) => within(statsBar()).getByRole('group', { name });
    await waitFor(() => expect(group('Memory')).toHaveTextContent('5.9 MiB / 7.8 MiB'));
    expect(group('Disk')).toHaveTextContent('Disk / 40%');
    expect(group('Uptime')).toHaveTextContent('Up 1 h 0 min');
    expect(within(statsBar()).queryByText(/solid|dashed/)).toBeNull();
    // Hostile values from a buggy server read as unavailable.
    first.receive('{"type":"stats","cpu":-1,"mem_total":-5,"mem_used":1,"load":"x","uptime":1e400}');
    await waitFor(() => expect(group('Memory')).toHaveTextContent('Mem unavailable'));
    expect(group('Load')).toHaveTextContent('Load unavailable');

    // A split moves the focus: the new pane is on, the old one off.
    await shortcut('Equal');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    const second = FakeSocket.all[1];
    second.receive('{"type":"connected"}');
    await waitFor(() => expect(statsSent(second)).toEqual([{ type: 'stats', on: true }]));
    expect(statsSent(first).at(-1)).toEqual({ type: 'stats', on: false });
    second.receive('{"type":"stats","state":"disabled"}');
    expect(await within(statsBar()).findByText(/Host statistics are off for this host/)).toBeInTheDocument();

    // A hidden page sends off; visible again, on.
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' });
    document.dispatchEvent(new Event('visibilitychange'));
    await waitFor(() => expect(statsSent(second).at(-1)).toEqual({ type: 'stats', on: false }));
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' });
    document.dispatchEvent(new Event('visibilitychange'));
    await waitFor(() => expect(statsSent(second).at(-1)).toEqual({ type: 'stats', on: true }));

    // The place toggle moves the bar above the panes and is remembered.
    expect(statsBar()).toHaveClass('bar--bottom');
    await fireEvent.click(within(statsBar()).getByRole('button', { name: 'Move the statistics bar to the top' }));
    expect(statsBar()).toHaveClass('bar--top');
    expect(JSON.parse(localStorage.getItem('lumarack-stats-bar')!)).toEqual({ on: true, place: 'top' });
    // Hiding the bar turns statistics off everywhere.
    await fireEvent.click(within(statsBar()).getByRole('button', { name: 'Hide host statistics' }));
    await waitFor(() => expect(statsSent(second).at(-1)).toEqual({ type: 'stats', on: false }));
    expect(within(statsBar()).getByText('Statistics are hidden.')).toBeInTheDocument();
  });

  it('works when storage is unavailable', async () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    await start();
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    await waitFor(() => expect(statsSent(sock)).toEqual([{ type: 'stats', on: true }]));
    await fireEvent.click(within(statsBar()).getByRole('button', { name: 'Move the statistics bar to the top' }));
    expect(statsBar()).toHaveClass('bar--top');
    vi.restoreAllMocks();
  });
});

describe('fleet status view', () => {
  it('shows over the tabs without closing a terminal, selects a host, and goes back', async () => {
    await start();
    const sock = await openFromDetail('10.0.0.5');
    routes[`POST ${ws}/hosts/filter?limit=1000`] = { status: 200, body: { hosts: [host('h1', 'db-01', 'prod'), host('h3', 'lab-01', 'lab')], next: null } };
    await fireEvent.click(screen.getByRole('treeitem', { name: /^Frankfurt/ }));
    await fireEvent.click(await within(aside()).findByRole('button', { name: 'Hardware status' }));

    const fleet = await screen.findByRole('region', { name: 'Hardware status' });
    await within(fleet).findByRole('table');
    // The tabs are hidden, not destroyed: the terminal stays connected.
    expect(screen.queryByRole('region', { name: 'Terminal on db-01' })).not.toBeInTheDocument();
    expect(document.querySelector('[aria-label="Terminal on db-01"]')).not.toBeNull();
    expect(sock.readyState).toBe(FakeSocket.OPEN);
    expect(sock.closedWith).toBeUndefined();
    expect(xt.all[0].dispose).not.toHaveBeenCalled();

    // A row selects its host in the tree and opens its detail; the table stays.
    await fireEvent.click(within(fleet).getByRole('button', { name: 'lab-01' }));
    await within(aside()).findByText('10.0.3.5:22');
    expect(screen.getByRole('treeitem', { name: /lab-01/ })).toHaveAttribute('aria-selected', 'true');
    expect(within(fleet).getByRole('button', { name: 'lab-01' }).closest('tr')).toHaveAttribute('aria-current', 'true');

    await fireEvent.click(within(fleet).getByRole('button', { name: 'Back to tabs' }));
    expect(screen.queryByRole('region', { name: 'Hardware status' })).not.toBeInTheDocument();
    expect(pane('db-01')).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('gives way to a new terminal, so every pane shows its environment, and ignores pane shortcuts meanwhile', async () => {
    await start();
    await openFromDetail('10.0.0.5');
    routes[`POST ${ws}/hosts/filter?limit=1000`] = { status: 200, body: { hosts: [host('h3', 'lab-01', 'lab')], next: null } };
    await fireEvent.click(screen.getByRole('treeitem', { name: /^Frankfurt/ }));
    await fireEvent.click(await within(aside()).findByRole('button', { name: 'Hardware status' }));
    const fleet = await screen.findByRole('region', { name: 'Hardware status' });
    expect(within(fleet).getByRole('heading', { name: /Hardware status/ })).toHaveFocus();

    await shortcut('KeyW');
    expect(document.querySelector('[aria-label="Terminal on db-01"]')).not.toBeNull();

    await fireEvent.click(await within(fleet).findByRole('button', { name: 'lab-01' }));
    await within(aside()).findByText('10.0.3.5:22');
    await openFromDetail('10.0.3.5');
    expect(screen.queryByRole('region', { name: 'Hardware status' })).not.toBeInTheDocument();
    expect(within(pane('lab-01')).getByText('lab')).toHaveClass('lr-env--lab');
  });
});

describe('pop-out windows (T9.2b)', () => {
  const ticket = 'R'.repeat(43);
  const fakeWindow = () => ({ closed: false, postMessage: vi.fn(), focus: vi.fn() });
  const message = (data: unknown, origin: string, source: unknown) => {
    const e = new MessageEvent('message', { data, origin });
    Object.defineProperty(e, 'source', { value: source });
    window.dispatchEvent(e);
  };

  async function popOut() {
    const win = fakeWindow();
    const open = vi.fn(() => win);
    vi.stubGlobal('open', open);
    await start();
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    await fireEvent.click(await within(bar()).findByRole('button', { name: 'Move to new window: db-01' }));
    expect(open).toHaveBeenCalledTimes(1);
    const url = String((open.mock.calls[0] as unknown[])[0]);
    expect(url).toMatch(/^\/popout\?w=[a-z0-9]{16}$/);
    expect(sock.controls().at(-1)).toEqual({ type: 'detach' });
    expect(within(pane('db-01')).getByRole('status')).toHaveTextContent('Moving to another window');
    sock.receive(JSON.stringify({ type: 'detached', ticket }));
    return { win, sock, w: url.slice('/popout?w='.length) };
  }

  it('hands the ticket only to the window it opened, and the pane goes once moved', async () => {
    const { win, sock, w } = await popOut();
    const hello = { type: 'lumarack.hello', window: w };
    message(hello, 'https://bmc.example', win);
    message(hello, location.origin, fakeWindow());
    message({ type: 'lumarack.hello', window: 'zzzzzzzzzzzzzzzz' }, location.origin, win);
    await new Promise((r) => setTimeout(r, 20));
    expect(win.postMessage).not.toHaveBeenCalled();

    message(hello, location.origin, win);
    await waitFor(() => expect(win.postMessage).toHaveBeenCalledTimes(1));
    expect(win.postMessage).toHaveBeenCalledWith(
      {
        type: 'lumarack.panes',
        window: w,
        panes: [{ workspace: 'w1', hostId: 'h1', hostName: 'db-01', environment: 'prod', endpointId: 'e1', endpoint: '10.0.0.5:22', ticket }],
      },
      location.origin,
    );
    // A second hello gets nothing: the tickets went once.
    message(hello, location.origin, win);
    await new Promise((r) => setTimeout(r, 20));
    expect(win.postMessage).toHaveBeenCalledTimes(1);

    sock.end(4002, 'moved');
    expect(await screen.findByText('The terminal on db-01 moved to another window.')).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: /Terminal on db-01/ })).toBeNull();
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('attaches the terminal here again when the window closes before it asks', async () => {
    const { win, sock } = await popOut();
    win.closed = true;
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2), { timeout: 3000 });
    const again = FakeSocket.all[1];
    expect(again.url).toMatch(/\/hosts\/h1\/endpoints\/e1\/terminal\/attach$/);
    expect(again.protocols).toContain(`lumarack.reattach.${ticket}`);
    // The old socket gave its terminal up; only the new one is in use.
    expect(sock.readyState).toBe(FakeSocket.CLOSED);
    expect(win.postMessage).not.toHaveBeenCalled();
  });

  it('takes panes back only from a window it opened, and attaches them', async () => {
    await start();
    const handoff = { workspace: 'w1', hostId: 'h3', hostName: 'lab-01', environment: 'lab', endpointId: 'e3', endpoint: '10.0.3.5:22', ticket };
    const back = { type: 'lumarack.return', window: 'abcdefgh01234567', panes: [handoff] };
    message(back, location.origin, fakeWindow());
    message(back, location.origin, { opener: {} });
    message(back, 'https://bmc.example', { opener: window });
    await new Promise((r) => setTimeout(r, 20));
    expect(FakeSocket.all).toHaveLength(0);
    message(back, location.origin, { opener: window });
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    expect(FakeSocket.all[0].url).toMatch(/\/hosts\/h3\/endpoints\/e3\/terminal\/attach$/);
    expect(within(pane('lab-01')).getByText('lab')).toBeInTheDocument();
  });

  it('says so when the browser blocks the window, and detaches nothing', async () => {
    vi.stubGlobal('open', vi.fn(() => null));
    await start();
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    await fireEvent.click(await within(bar()).findByRole('button', { name: 'Move to new window: db-01' }));
    expect(await screen.findByText(/blocked the new window/)).toBeInTheDocument();
    expect(sock.controls()).not.toContainEqual({ type: 'detach' });
  });

  it('offers no pop out before a terminal connects', async () => {
    await start('operator', { desktop: true });
    routes['POST /api/desktop/socket-ticket'] = { status: 200, body: { ticket } };
    await openFromDetail('10.0.0.5');
    await screen.findByText(/Connecting/);
    expect(screen.queryByRole('button', { name: /Move to new window/ })).toBeNull();
  });
});

describe('desktop pop-out windows (T9.2c)', () => {
  const ticket = 'R'.repeat(43);
  beforeEach(() => vi.stubGlobal('open', vi.fn()));

  async function connected() {
    await start('operator', { desktop: true });
    routes['POST /api/desktop/socket-ticket'] = { status: 200, body: { ticket } };
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    return sock;
  }

  it('asks Go for the window, hands the ticket to it through the handoff, and never calls window.open', async () => {
    const sock = await connected();
    routes['POST /api/desktop/windows'] = { status: 201 };
    await fireEvent.click(await within(bar()).findByRole('button', { name: 'Move to new window: db-01' }));
    await waitFor(() => expect(sock.controls().at(-1)).toEqual({ type: 'detach' }));
    const asked = server.bodyOf('POST', '/api/desktop/windows');
    expect(asked).toEqual({ view: 'popout', window: expect.stringMatching(/^[a-z0-9]{16}$/) });
    const give = `/api/desktop/windows/${asked.window}/handoff`;
    routes[`POST ${give}`] = { status: 204 };
    sock.receive(JSON.stringify({ type: 'detached', ticket }));
    await waitFor(() =>
      expect(server.bodyOf('POST', give)).toEqual({
        panes: [{ workspace: 'w1', hostId: 'h1', hostName: 'db-01', environment: 'prod', endpointId: 'e1', endpoint: '10.0.0.5:22', ticket }],
      }),
    );
    expect(window.open).not.toHaveBeenCalled();
    sock.end(4002, 'moved');
    expect(await screen.findByText('The terminal on db-01 moved to another window.')).toBeInTheDocument();
  });

  it('says why when Go opens no window, and detaches nothing', async () => {
    const sock = await connected();
    routes['POST /api/desktop/windows'] = { status: 429, body: { error: 'Lumarack has 8 windows open. Close one, then try again.' } };
    await fireEvent.click(await within(bar()).findByRole('button', { name: 'Move to new window: db-01' }));
    expect(await screen.findByText(/8 windows open/)).toBeInTheDocument();
    expect(sock.controls()).not.toContainEqual({ type: 'detach' });
  });

  it('keeps the terminal and closes the empty window when the handoff is refused', async () => {
    const sock = await connected();
    routes['POST /api/desktop/windows'] = { status: 201 };
    await fireEvent.click(await within(bar()).findByRole('button', { name: 'Move to new window: db-01' }));
    await waitFor(() => expect(sock.controls().at(-1)).toEqual({ type: 'detach' }));
    const w = server.bodyOf('POST', '/api/desktop/windows').window;
    routes[`POST /api/desktop/windows/${w}/handoff`] = { status: 404, body: { error: 'That window is not open.' } };
    routes[`DELETE /api/desktop/windows/${w}`] = { status: 204 };
    sock.receive(JSON.stringify({ type: 'detached', ticket }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(FakeSocket.all[1].protocols).toContain(`lumarack.reattach.${ticket}`);
    await waitFor(() => expect(server.calls.some((c) => c.method === 'DELETE' && c.path === `/api/desktop/windows/${w}`)).toBe(true));
  });

  it('takes back what a pop-out handed to the main window', async () => {
    const handoff = { workspace: 'w1', hostId: 'h3', hostName: 'lab-01', environment: 'lab', endpointId: 'e3', endpoint: '10.0.3.5:22', ticket };
    history.replaceState(null, '', '/?w=w1&host=h1');
    await start('operator', { desktop: true });
    routes['POST /api/desktop/socket-ticket'] = { status: 200, body: { ticket: 'S'.repeat(43) } };
    routes['DELETE /api/desktop/windows/main/handoff'] = [{ status: 200, body: { panes: [handoff] } }, { status: 404, body: { error: 'none' } }];
    // A pop-out says, over the channel and without the ticket, that a handoff waits.
    const ch = new BroadcastChannel('lumarack-windows');
    ch.postMessage({ type: 'handoff', window: 'main' });
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1), { timeout: 3000 });
    ch.close();
    expect(FakeSocket.all[0].url).toMatch(/\/hosts\/h3\/endpoints\/e3\/terminal\/attach$/);
    expect(FakeSocket.all[0].protocols).toContain(`lumarack.reattach.${ticket}`);
    expect(within(pane('lab-01')).getByText('lab')).toBeInTheDocument();
  });
});

describe('saved layouts (T9.2d)', () => {
  const id = '0123456789abcdef';
  const summary = { id, name: 'Desk', openAtStart: true, updatedAt: '2026-12-12T10:00:00Z' };
  const pane = (host: string, endpoint: string, kind = 'terminal') => ({ pane: { host, endpoint, kind } });
  const layout = {
    windows: [
      {
        tabs: [
          { root: { dir: 'row', ratio: 0.6, a: pane('h1', 'e1'), b: pane('h3', 'e3', 'sftp') } },
          // h2 is gone, and h1 has no endpoint e9: both are left out.
          { root: pane('h2', 'e2') },
          { root: pane('h1', 'e9') },
        ],
      },
      { tabs: [{ root: pane('h3', 'e3') }] },
    ],
  };
  const restoreRoutes = {
    [`GET ${ws}/layouts`]: { status: 200, body: { layouts: [summary] } },
    [`GET ${ws}/layouts/${id}`]: { status: 200, body: { ...summary, layout } },
    [`GET ${ws}/hosts/h2`]: { status: 404, body: { error: 'No such host.' } },
    [`GET ${ws}/hosts/h2/settings`]: { status: 404, body: { error: 'No such host.' } },
  };
  /** A request that would open a terminal or a files connection. */
  const connections = () => FakeSocket.all.length + server.calls.filter((c) => c.path.includes('/sftp/')).length;

  it('restores the layout marked open at start disconnected, drops what is gone, and connects nothing until asked', async () => {
    await start('operator', { more: restoreRoutes });
    expect(await screen.findByText(/2 panes were left out/)).toBeInTheDocument();
    // One tab of two panes, each waiting for Connect; nothing connected.
    const tabs = within(bar()).getAllByRole('listitem');
    expect(tabs).toHaveLength(1);
    expect(screen.getAllByText('Restored from a saved layout. Nothing is connected until you connect.')).toHaveLength(2);
    expect(within(screen.getByRole('region', { name: 'Terminal on db-01' })).getByText('prod')).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Files on lab-01' })).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 30));
    expect(connections()).toBe(0);
    expect(server.writes()).toEqual([]);

    // The pop-out waits for its own click on the web.
    const opened = { closed: false, focus: vi.fn(), postMessage: vi.fn() };
    const open = vi.fn(() => opened);
    vi.stubGlobal('open', open);
    await fireEvent.click(screen.getByRole('button', { name: 'Open window 2 of 2' }));
    expect(open).toHaveBeenCalledWith(expect.stringMatching(/^\/popout\?w=[a-z0-9]{16}$/), expect.any(String), expect.any(String));
    expect(screen.queryByRole('button', { name: /Open window/ })).toBeNull();
    expect(connections()).toBe(0);

    // Connect all lists the hosts, prod first, and only its confirm connects.
    await fireEvent.click(screen.getByRole('button', { name: 'Connect all (2)' }));
    const dialog = screen.getByRole('dialog', { name: 'Connect 2 panes?' });
    const items = within(dialog).getAllByRole('listitem');
    expect(items[0]).toHaveTextContent('db-01');
    expect(within(items[0]).getByText('prod')).toBeInTheDocument();
    expect(items[1]).toHaveTextContent('lab-01');
    expect(connections()).toBe(0);
    routes[`POST ${ws}/hosts/h3/endpoints/e3/sftp/list`] = { status: 200, body: { path: '/root', entries: [], truncated: false } };
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Connect 2 panes' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    expect(FakeSocket.all[0].url).toContain('/hosts/h1/endpoints/e1/terminal');
    await waitFor(() => expect(server.calls.some((c) => c.path === `${ws}/hosts/h3/endpoints/e3/sftp/list`)).toBe(true));
  });

  it('gives a restored pop-out its tabs by postMessage to that window only, IDs only and once', async () => {
    await start('operator', { more: restoreRoutes });
    await screen.findByRole('button', { name: 'Open window 2 of 2' });
    const win = { closed: false, focus: vi.fn(), postMessage: vi.fn() };
    vi.stubGlobal('open', vi.fn(() => win));
    await fireEvent.click(screen.getByRole('button', { name: 'Open window 2 of 2' }));
    const w = (window.open as unknown as { mock: { calls: string[][] } }).mock.calls[0][0].slice('/popout?w='.length);
    const hello = (source: unknown, window = w) => {
      const e = new MessageEvent('message', { data: { type: 'lumarack.hello', window }, origin: location.origin });
      Object.defineProperty(e, 'source', { value: source });
      globalThis.window.dispatchEvent(e);
    };
    // The channel gets no answer on the web, whoever asks.
    const ch = new BroadcastChannel('lumarack-windows');
    const got: unknown[] = [];
    ch.onmessage = (e) => got.push(e.data);
    ch.postMessage({ type: 'restore-ask', window: w });
    // Another window, or another window ID, gets nothing.
    hello({ closed: false, postMessage: vi.fn() });
    hello(win, 'zzzzzzzzzzzzzzzz');
    await new Promise((r) => setTimeout(r, 30));
    expect(win.postMessage).not.toHaveBeenCalled();
    hello(win);
    hello(win);
    await new Promise((r) => setTimeout(r, 30));
    ch.close();
    expect(got).toEqual([]);
    expect(win.postMessage).toHaveBeenCalledTimes(1);
    expect(win.postMessage).toHaveBeenCalledWith(
      { type: 'lumarack.restore', window: w, workspace: 'w1', tabs: layout.windows[1].tabs },
      location.origin,
    );
  });

  it('saves the current tabs as IDs and geometry only, and lists, renames and deletes layouts', async () => {
    await start();
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    routes[`POST ${ws}/layouts`] = { status: 201, body: { ...summary, openAtStart: false } };
    await fireEvent.click(screen.getByRole('button', { name: 'Saved layouts' }));
    const dialog = screen.getByRole('dialog', { name: 'Saved layouts' });
    await within(dialog).findByText('No saved layouts in this workspace.');
    await fireEvent.input(within(dialog).getByLabelText('Save the current windows as'), { target: { value: ' ' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Give the layout a name');
    await fireEvent.input(within(dialog).getByLabelText('Save the current windows as'), { target: { value: 'Desk' } });
    routes[`GET ${ws}/layouts`] = { status: 200, body: { layouts: [{ ...summary, openAtStart: false }] } };
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await within(dialog).findByText('Desk');
    const body = server.bodyOf('POST', `${ws}/layouts`);
    expect(body).toEqual({ name: 'Desk', layout: { windows: [{ tabs: [{ root: { pane: { host: 'h1', endpoint: 'e1', kind: 'terminal' } } }] }] } });
    expect(JSON.stringify(body)).not.toMatch(/db-01|10\.0\.0\.5|ticket/);

    routes[`PATCH ${ws}/layouts/${id}`] = { status: 200, body: { ...summary, name: 'Night' } };
    routes[`GET ${ws}/layouts`] = { status: 200, body: { layouts: [{ ...summary, name: 'Night' }] } };
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Rename' }));
    await fireEvent.input(within(dialog).getByLabelText('New name for Desk'), { target: { value: 'Night' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Rename' }));
    await within(dialog).findByText('Night');
    expect(server.bodyOf('PATCH', `${ws}/layouts/${id}`)).toEqual({ name: 'Night' });

    routes[`DELETE ${ws}/layouts/${id}`] = { status: 204 };
    routes[`GET ${ws}/layouts`] = { status: 200, body: { layouts: [] } };
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete Night' }));
    await within(dialog).findByText('No saved layouts in this workspace.');
    // Saving and listing layouts never touched the open terminal.
    expect(FakeSocket.all).toHaveLength(1);
    expect(sock.closedWith).toBeUndefined();
  });
});

describe('macros (T9.5)', () => {
  const ids = ['0190c0de-0000-7000-8000-000000000001', '0190c0de-0000-7000-8000-000000000002'];
  const macro = (over: Record<string, unknown>) => ({
    scope: 'personal',
    params: [],
    shortcut: '',
    revision: 1,
    updatedBy: 'u1',
    updatedByName: 'ann',
    updatedAt: '2026-12-01T10:00:00Z',
    ...over,
  });
  const more = {
    [`GET ${ws}/macros`]: {
      status: 200,
      body: {
        macros: [
          macro({ id: ids[0], name: 'Uptime', body: 'uptime', shortcut: 'Ctrl+Alt+U' }),
          macro({ id: ids[1], name: 'Restart', body: 'systemctl restart {{svc}}', params: [{ name: 'svc', default: 'nginx', choices: [], description: '' }] }),
        ],
      },
    },
    [`GET ${ws}/macros-prefs`]: { status: 200, body: { sent: {}, shortcuts: {}, pinned: [ids[1]] } },
  };

  it('types a one-line snippet from its shortcut without Enter, and opens the send dialog from a pinned macro', async () => {
    await start('operator', { more });
    const prod = await openFromDetail('10.0.0.5');
    prod.receive('{"type":"connected"}');
    await within(pane('db-01')).findByText('Connected');

    // The shortcut is the app's: xterm does not take it.
    const key = { code: 'KeyU', key: 'u', ctrlKey: true, altKey: true };
    expect(xt.all[0].key!(new KeyboardEvent('keydown', key))).toBe(false);
    await fireEvent.keyDown(window, key);
    expect(prod.input()).toBe('uptime');
    // An unbound Ctrl+Alt key and AltGr text stay the terminal's.
    expect(xt.all[0].key!(new KeyboardEvent('keydown', { code: 'KeyQ', key: '@', ctrlKey: true, altKey: true }))).toBe(true);
    expect(xt.all[0].key!(new KeyboardEvent('keydown', { code: 'KeyK', key: 'k', ctrlKey: true, altKey: true }))).toBe(true);

    const toolbar = screen.getByRole('toolbar', { name: 'Macros' });
    await fireEvent.click(within(toolbar).getByRole('button', { name: 'Restart' }));
    const dialog = await screen.findByRole('dialog', { name: 'Send macro Restart' });
    expect(prod.input()).toBe('uptime');
    expect(within(dialog).getByLabelText('Final text')).toHaveTextContent('systemctl restart nginx');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Run' }));
    expect(prod.input()).toBe('uptimesystemctl restart nginx\r');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('runs no macro shortcut while a dialog lies over the terminals', async () => {
    await start('operator', { more });
    const prod = await openFromDetail('10.0.0.5');
    prod.receive('{"type":"connected"}');
    await within(pane('db-01')).findByText('Connected');
    paste('db-01', 'a\nb');
    await screen.findByRole('dialog', { name: 'Paste into prod host db-01?' });
    await screen.findByRole('toolbar', { name: 'Macros' });
    await fireEvent.keyDown(window, { code: 'KeyU', key: 'u', ctrlKey: true, altKey: true });
    expect(prod.input()).toBe('');
  });
});

describe('Telnet panes (T9.7)', () => {
  const target = (id: string, hostId: string, address: string) => ({ id, hostId, address, port: 23, createdAt: '2026-12-01T00:00:00Z' });
  const telnetOn = (role = 'operator'): Record<string, Reply | Reply[]> => ({
    'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', color: '', role, runFleet: true }] } },
    [`GET ${ws}/telnet-policy`]: { status: 200, body: { mode: 'on' } },
    [`GET ${ws}/hosts/h1/telnet`]: { status: 200, body: [target('t1', 'h1', '10.0.0.9')] },
    [`GET ${ws}/hosts/h3/telnet`]: { status: 200, body: [target('t3', 'h3', '10.0.3.9')] },
  });
  const banner = 'Telnet is unencrypted. Anything you type, including passwords, can be read on the network.';
  const telnetPane = (name: string) => screen.getByRole('region', { name: (n: string) => n.startsWith(`Terminal on ${name}, Telnet, unencrypted`) });

  async function openTelnet(address: string) {
    const n = FakeSocket.all.length;
    await fireEvent.click(await within(aside()).findByRole('button', { name: `Open Telnet (unencrypted) on ${address}:23` }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(n + 1));
    return FakeSocket.all[n];
  }

  it('opens the Telnet socket with the banner, badges and path, and offers no Pop out or Broadcast', async () => {
    await start('operator', { more: telnetOn() });
    await selectLab();
    const sock = await openTelnet('10.0.3.9');
    expect(sock.url).toContain('/api/workspaces/w1/hosts/h3/telnet/t3/terminal?cols=80&rows=24');
    expect(sock.protocols[0]).toBe('lumarack.terminal.v1');
    const p = telnetPane('lab-01');
    expect(within(p).getByRole('note')).toHaveTextContent(banner);
    expect(within(p).getByText('Telnet, unencrypted')).toBeInTheDocument();
    expect(within(bar()).getByText('Telnet, unencrypted')).toBeInTheDocument();
    expect(within(bar()).getByText('lab')).toBeInTheDocument();

    sock.receive('{"type":"connected","recording":false,"path":"jump"}');
    expect(await within(p).findByText('Through the SSH jump host: the unencrypted leg starts at the jump host.')).toBeInTheDocument();
    // The banner stays: it has no dismiss control.
    expect(within(within(p).getByRole('note')).queryByRole('button')).toBeNull();
    expect(screen.queryByRole('button', { name: /Move to new window/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Broadcast to/ })).toBeNull();

    xt.all[0].data!('ls\r');
    expect(sock.input()).toBe('ls\r');
    // A split opens another Telnet pane on the same target (lab: no confirmation).
    await fireEvent.click(within(p).getByRole('button', { name: 'Split right: terminal on lab-01' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(FakeSocket.all[1].url).toContain('/hosts/h3/telnet/t3/terminal');
    FakeSocket.all[1].receive('{"type":"connected","path":"direct"}');
    expect(await screen.findByText('Direct from the Lumarack server.')).toBeInTheDocument();
    // Two panes, still no Pop out and no Broadcast on either.
    expect(screen.queryByRole('button', { name: /Move to new window/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Broadcast to/ })).toBeNull();
    // Only resize and active ever go out: no stats, detach, group or live.
    for (const s of FakeSocket.all) for (const c of s.controls()) expect(['resize', 'active']).toContain(c.type);
  });

  it('asks for the host name before a Telnet pane on prod, also for a split', async () => {
    await start('operator', { more: telnetOn() });
    await fireEvent.click(await within(aside()).findByRole('button', { name: 'Open Telnet (unencrypted) on 10.0.0.9:23' }));
    let dialog = await screen.findByRole('dialog', { name: 'Open Telnet on prod host db-01?' });
    expect(dialog).toHaveTextContent(banner);
    const open = within(dialog).getByRole('button', { name: 'Open Telnet' });
    expect(open).toBeDisabled();
    await fireEvent.input(within(dialog).getByLabelText('Type the host name to confirm'), { target: { value: 'DB-01' } });
    expect(open).toBeDisabled();
    expect(FakeSocket.all).toHaveLength(0);
    await fireEvent.input(within(dialog).getByLabelText('Type the host name to confirm'), { target: { value: 'db-01' } });
    await fireEvent.click(open);
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    expect(FakeSocket.all[0].url).toContain('/hosts/h1/telnet/t1/terminal');

    await fireEvent.click(within(telnetPane('db-01')).getByRole('button', { name: 'Split down: terminal on db-01' }));
    dialog = await screen.findByRole('dialog', { name: 'Open Telnet on prod host db-01?' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('lists Telnet targets in the palette with the unencrypted label', async () => {
    await start('operator', { more: telnetOn() });
    await within(aside()).findByRole('button', { name: /Open Telnet/ });
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await fireEvent.click(await screen.findByRole('option', { name: 'Open Telnet (unencrypted) to 10.0.0.9:23 on db-01' }));
    expect(await screen.findByRole('dialog', { name: 'Open Telnet on prod host db-01?' })).toBeInTheDocument();
  });

  it('asks again on Reconnect of a prod Telnet pane, and Cancel opens nothing', async () => {
    await start('operator', { more: telnetOn() });
    await fireEvent.click(await within(aside()).findByRole('button', { name: 'Open Telnet (unencrypted) on 10.0.0.9:23' }));
    let dialog = await screen.findByRole('dialog', { name: 'Open Telnet on prod host db-01?' });
    await fireEvent.input(within(dialog).getByLabelText('Type the host name to confirm'), { target: { value: 'db-01' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Open Telnet' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    FakeSocket.all[0].receive('{"type":"connected","path":"direct"}');
    FakeSocket.all[0].end(1000, 'remote_closed');
    await fireEvent.click(await within(telnetPane('db-01')).findByRole('button', { name: 'Reconnect' }));
    dialog = await screen.findByRole('dialog', { name: 'Open Telnet on prod host db-01?' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(FakeSocket.all).toHaveLength(1);
    await fireEvent.click(within(telnetPane('db-01')).getByRole('button', { name: 'Reconnect' }));
    dialog = await screen.findByRole('dialog', { name: 'Open Telnet on prod host db-01?' });
    await fireEvent.input(within(dialog).getByLabelText('Type the host name to confirm'), { target: { value: 'db-01' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Open Telnet' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(FakeSocket.all[1].url).toContain('/hosts/h1/telnet/t1/terminal');
  });

  it('asks on Reconnect when the host became prod after the pane opened', async () => {
    await start('operator', { more: telnetOn() });
    await selectLab();
    const sock = await openTelnet('10.0.3.9');
    expect(within(telnetPane('lab-01')).getByText('lab')).toBeInTheDocument();
    routes[`GET ${ws}/hosts/h3/settings`] = settings('prod');
    sock.receive('{"type":"connected","path":"direct"}');
    sock.end(1000, 'idle');
    await fireEvent.click(await within(telnetPane('lab-01')).findByRole('button', { name: 'Reconnect' }));
    const dialog = await screen.findByRole('dialog', { name: 'Open Telnet on prod host lab-01?' });
    // The pane shows the environment read now.
    expect(within(telnetPane('lab-01')).getByText('prod')).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('shows the new end reasons as text', async () => {
    await start('operator', { more: telnetOn() });
    await selectLab();
    const sock = await openTelnet('10.0.3.9');
    sock.receive('{"type":"connected","path":"direct"}');
    sock.end(1000, 'idle');
    expect(await within(telnetPane('lab-01')).findByRole('alert')).toHaveTextContent(
      'The Telnet connection was closed after 15 minutes without traffic.',
    );
  });
});

describe('recording a macro (R0.10, T102)', () => {
  it('records from the screen, and saves only when the user says so', async () => {
    await start('operator', {
      more: {
        [`GET ${ws}/macros`]: { status: 200, body: { macros: [] } },
        [`GET ${ws}/macros-prefs`]: { status: 200, body: { sent: {}, shortcuts: {}, pinned: [] } },
      },
    });
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    await within(pane('db-01')).findByText('Connected');
    const t = xt.all[0];

    await fireEvent.click(await screen.findByRole('button', { name: 'Record macro' }));
    expect(screen.getByText('Recording a macro in db-01')).toBeInTheDocument();
    const enter = async (text: string, echoed: boolean) => {
      for (const ch of text) {
        t.key!(new KeyboardEvent('keydown', { key: ch }));
        t.data!(ch);
        await Promise.resolve();
      }
      if (echoed) t.screen += text;
      t.key!(new KeyboardEvent('keydown', { key: 'Enter' }));
      t.data!('\r');
      t.lineFeed!();
      t.screen = '';
      await Promise.resolve();
    };
    await enter('uptime', true);
    await enter('hunter2', false);
    await fireEvent.click(screen.getByRole('button', { name: 'Stop recording' }));

    const dialog = await screen.findByRole('dialog', { name: 'Save the recorded macro' });
    expect(within(dialog).getByLabelText('Command')).toHaveValue('uptime');
    expect(dialog).toHaveTextContent('1 line was left out: nothing was shown on screen, maybe a password.');
    expect(dialog).not.toHaveTextContent('hunter2');
    expect(server.writes().filter((c) => !c.path.endsWith('/recent'))).toHaveLength(0);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Discard recording' }));
    expect(server.writes().filter((c) => !c.path.endsWith('/recent'))).toHaveLength(0);
  });
});

describe('recording per workspace (R0.10)', () => {
  it('offers no recording of another workspace terminal', async () => {
    const two = [
      { id: 'w1', name: 'Client A', color: '', role: 'operator' },
      { id: 'w2', name: 'Client B', color: '', role: 'operator' },
    ];
    const empty = (w: string): Record<string, Reply> => ({
      [`GET /api/workspaces/${w}/macros`]: { status: 200, body: { macros: [] } },
      [`GET /api/workspaces/${w}/macros-prefs`]: { status: 200, body: { sent: {}, shortcuts: {}, pinned: [] } },
    });
    await start('operator', { more: { 'GET /api/workspaces': { status: 200, body: { workspaces: two } }, ...empty('w1'), ...empty('w2') } });
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    await within(pane('db-01')).findByText('Connected');
    expect(await screen.findByRole('button', { name: 'Record macro' })).toBeInTheDocument();
    await fireEvent.change(screen.getByRole('combobox', { name: 'Workspace' }), { target: { value: 'w2' } });
    // The terminal stays open and focused; its lines are not another workspace's macro.
    await screen.findByRole('button', { name: 'Macros' });
    expect(pane('db-01')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Record macro' })).toBeNull();
  });
});

describe('split layouts (R0.10)', () => {
  it('opens a grid from open panes and empty ones without reconnecting, and fills an empty pane', async () => {
    await start('operator', {
      more: { [`POST ${ws}/hosts/filter?limit=1000`]: { status: 200, body: { hosts: [host('h3', 'lab-01', 'lab')], next: null } } },
    });
    await openFromDetail('10.0.0.5');
    await fireEvent.click(screen.getByRole('button', { name: 'Multi-screen' }));
    const dialog = await screen.findByRole('dialog', { name: 'Multi-screen' });
    // The front tab's terminal is chosen already.
    expect(within(dialog).getByRole('checkbox', { name: /db-01/ })).toBeChecked();
    await fireEvent.click(within(dialog).getByRole('radio', { name: '4 panes' }));
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Open 4 panes' }));
    await waitFor(() => expect(screen.getAllByRole('region', { name: 'Empty pane' })).toHaveLength(3));
    expect(FakeSocket.all).toHaveLength(1);
    expect(FakeSocket.all[0].closedWith).toBeUndefined();

    await fireEvent.click(within(screen.getAllByRole('region', { name: 'Empty pane' })[0]).getByRole('button', { name: 'Choose host' }));
    const chooser = await screen.findByRole('dialog', { name: 'Choose a host' });
    await fireEvent.click(await within(chooser).findByRole('radio', { name: /lab-01/ }));
    await fireEvent.click(within(chooser).getByRole('button', { name: 'Open' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(pane('lab-01')).toBeInTheDocument();
    expect(screen.getAllByRole('region', { name: 'Empty pane' })).toHaveLength(2);
  });
});

describe('multi-screen (R0.13)', () => {
  it('takes open terminals and hosts in one list, in the chosen order, and grows with them', async () => {
    await start('operator', {
      more: { [`POST ${ws}/hosts/filter?limit=1000`]: { status: 200, body: { hosts: [host('h3', 'lab-01', 'lab')], next: null } } },
    });
    await openFromDetail('10.0.0.5');
    await fireEvent.click(screen.getByRole('button', { name: 'Multi-screen' }));
    const dialog = await screen.findByRole('dialog', { name: 'Multi-screen' });
    await fireEvent.click(await within(dialog).findByRole('checkbox', { name: /lab-01/ }));
    const order = () => within(within(dialog).getByRole('list', { name: 'On screen, in this order' })).getAllByRole('listitem').map((l) => l.textContent);
    expect(order()[0]).toContain('db-01');
    expect(order()[1]).toContain('lab-01');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Move lab-01 earlier' }));
    expect(order()[0]).toContain('lab-01');
    expect(within(dialog).getByRole('status')).toHaveTextContent('lab-01 is in pane 1.');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Open 2 panes' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(FakeSocket.all[0].closedWith).toBeUndefined();
    expect(screen.queryAllByRole('region', { name: 'Empty pane' })).toHaveLength(0);
  });
});

describe('full screen (R0.10)', () => {
  it('maximizes a pane by shortcut and button, keeps Escape for the terminal and never remounts', async () => {
    await start();
    await openFromDetail('10.0.0.5');
    await shortcut('Equal');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    await shortcut('KeyF');
    expect(document.body.dataset.maximized).toBe('');
    expect(document.querySelectorAll('.slot.max')).toHaveLength(1);
    // Escape and the shortcut's key are the terminal's and the app's: Escape goes to xterm.
    expect(xt.all[1].key!(new KeyboardEvent('keydown', { key: 'Escape', code: 'Escape' }))).toBe(true);
    expect(xt.all[1].key!(new KeyboardEvent('keydown', { code: 'KeyF', altKey: true, shiftKey: true }))).toBe(false);
    await fireEvent.keyDown(window, { key: 'Escape' });
    expect(document.body.dataset.maximized).toBe('');
    await fireEvent.click(screen.getByRole('button', { name: 'Exit full screen' }));
    expect(document.body.dataset.maximized).toBeUndefined();
    expect(FakeSocket.all).toHaveLength(2);
    expect(FakeSocket.all.every((s) => s.closedWith === undefined)).toBe(true);
  });
});

describe('terminal comforts (R0.10)', () => {
  async function connected() {
    await start('operator');
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    await within(pane('db-01')).findByText('Connected');
    return sock;
  }

  it('reconnects a lost terminal into the same xterm, and Stop ends it', async () => {
    const sock = await connected();
    sock.end(1006, 'keepalive');
    const p = pane('db-01');
    await within(p).findByText(/Reconnecting in 2 s \(attempt 1 of 5\)/);
    await fireEvent.click(within(p).getByRole('button', { name: 'Reconnect now' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(xt.all).toHaveLength(1);
    FakeSocket.all[1].receive('{"type":"connected"}');
    await within(p).findByText('Connected');
    expect(new TextDecoder().decode(xt.all[0].written.at(-1))).toContain('Reconnected by Lumarack');
    xt.all[0].data!('x');
    expect(FakeSocket.all[1].input()).toBe('x');
    // Another automatic reconnect only once the pane was used.
    await fireEvent.pointerDown(p.querySelector('.screen')!);

    FakeSocket.all[1].end(1006);
    await fireEvent.click(await within(p).findByRole('button', { name: 'Stop' }));
    expect(within(p).queryByText(/Reconnecting in/)).toBeNull();
    expect(FakeSocket.all).toHaveLength(2);
  });

  it('never reconnects a shell that ended', async () => {
    const sock = await connected();
    sock.end(1000, 'remote_exit');
    await within(pane('db-01')).findByText('The shell on the host ended.');
    expect(within(pane('db-01')).queryByText(/Reconnecting/)).toBeNull();
  });
});

describe('new tab, duplicate and the tab menu (R0.12)', () => {
  const tabList = () => within(bar()).getAllByRole('listitem');
  const pick = (i: number) => tabList()[i].querySelector<HTMLButtonElement>('.pick')!;
  const tabMenu = async (i: number) => {
    await fireEvent.keyDown(pick(i), { key: 'F10', shiftKey: true });
    return screen.getByRole('menu', { name: /^Actions for tab/ });
  };

  it('opens a new session to a host from the plus button, with its environment in the menu', async () => {
    await start();
    await openFromDetail('10.0.0.5');
    await fireEvent.click(screen.getByRole('button', { name: 'New tab' }));
    const menu = screen.getByRole('menu', { name: 'New tab' });
    const host = within(menu).getByRole('menuitem', { name: /^db-01/ });
    expect(within(host).getByText('prod')).toHaveClass('lr-env--prod');
    expect(within(menu).getByRole('menuitem', { name: 'Other host…' })).toBeInTheDocument();
    expect(within(menu).queryByRole('menuitem', { name: /local/i })).toBeNull();
    await fireEvent.click(host);
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(FakeSocket.all[1].url).toContain('/hosts/h1/endpoints/e1/terminal');
    expect(tabList()).toHaveLength(2);
  });

  it('shows the reported directory on the tab and opens Files there', async () => {
    localStorage.setItem('lumarack-shell-prompt', '{"style":"blocks","ssh":true}');
    await start();
    const first = await openFromDetail('10.0.0.5');
    expect(first.url).toContain('prompt=blocks&promptDefault=1');
    first.receive('{"type":"connected"}');
    await screen.findAllByText('Connected');
    await waitFor(() => expect(xt.all[0].directory).toBeDefined());
    let menu = await tabMenu(0);
    expect(within(menu).queryByRole('menuitem', { name: 'Open Files here' })).toBeNull();
    await fireEvent.keyDown(menu, { key: 'Escape' });
    xt.all[0].directory!('/var/www/<b>');
    await waitFor(() => expect(pick(0).title).toContain('Directory: /var/www/<b>'));
    menu = await tabMenu(0);
    await fireEvent.click(within(menu).getByRole('menuitem', { name: 'Open Files here' }));
    await waitFor(() => expect(tabList()).toHaveLength(2));
    await waitFor(() => expect(server.calls.some((c) => c.path.endsWith('/sftp/list') && String(c.init.body).includes('/var/www/<b>'))).toBe(true));
    localStorage.removeItem('lumarack-shell-prompt');
  });

  it('duplicates a split tab by shortcut: new sessions, same layout, no ticket', async () => {
    await start();
    const first = await openFromDetail('10.0.0.5');
    first.receive('{"type":"connected"}');
    await screen.findAllByText('Connected');
    await shortcut('Equal');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    await shortcut('KeyD');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(4));
    expect(tabList()).toHaveLength(2);
    for (const sock of FakeSocket.all.slice(2)) {
      expect(sock.url).toContain('/hosts/h1/endpoints/e1/terminal?cols=');
      expect(sock.url).not.toContain('ticket');
    }
    expect(screen.getAllByRole('region', { name: /^Terminal on db-01/ })).toHaveLength(4);
    expect(first.closedWith).toBeUndefined();
  });

  it('renames a tab beside the host name, and closes the others', async () => {
    await start();
    await openFromDetail('10.0.0.5');
    await selectLab();
    await openFromDetail('10.0.3.5');
    let menu = await tabMenu(0);
    await fireEvent.click(within(menu).getByRole('menuitem', { name: 'Rename tab…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Rename tab db-01' });
    await fireEvent.input(within(dialog).getByLabelText('Tab name'), { target: { value: 'primary' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Rename' }));
    expect(within(tabList()[0]).getByText('primary')).toBeInTheDocument();
    expect(within(tabList()[0]).getByText('db-01')).toBeInTheDocument();
    expect(within(tabList()[0]).getByText('prod')).toHaveClass('lr-env--prod');
    menu = await tabMenu(0);
    await fireEvent.click(within(menu).getByRole('menuitem', { name: 'Close other tabs' }));
    expect(tabList()).toHaveLength(1);
    expect(within(tabList()[0]).getByText('primary')).toBeInTheDocument();
  });

  it('opens the tab menu by right-click, without a pop-out entry the tab cannot use', async () => {
    await start();
    await openFromDetail('10.0.0.5');
    await fireEvent.contextMenu(pick(0), { clientX: 10, clientY: 10 });
    const names = itemNames(screen.getByRole('menu', { name: 'Actions for tab db-01' }));
    expect(names).toEqual(expect.arrayContaining(['Duplicate tab', 'Rename tab…', 'Split right', 'Split down', 'Close']));
    expect(names).not.toContain('Close other tabs');
  });

  it('asks for the host name again before duplicating a Telnet tab on prod', async () => {
    await start('operator', {
      more: {
        [`GET ${ws}/telnet-policy`]: { status: 200, body: { mode: 'on' } },
        [`GET ${ws}/hosts/h1/telnet`]: { status: 200, body: [{ id: 't1', hostId: 'h1', address: '10.0.0.9', port: 23 }] },
      },
    });
    await fireEvent.click(await within(aside()).findByRole('button', { name: 'Open Telnet (unencrypted) on 10.0.0.9:23' }));
    const confirm = async () => {
      const dialog = await screen.findByRole('dialog', { name: 'Open Telnet on prod host db-01?' });
      const open = within(dialog).getByRole('button', { name: 'Open Telnet' });
      expect(open).toBeDisabled();
      return { dialog, open };
    };
    const typeName = async ({ dialog, open }: Awaited<ReturnType<typeof confirm>>) => {
      await fireEvent.input(within(dialog).getByRole('textbox'), { target: { value: 'db-01' } });
      await fireEvent.click(open);
    };
    await typeName(await confirm());
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    await shortcut('KeyD');
    const again = await confirm();
    expect(FakeSocket.all).toHaveLength(1);
    await fireEvent.click(within(again.dialog).getByRole('button', { name: 'Cancel' }));
    await settleTabs();
    expect(tabList()).toHaveLength(1);
    await shortcut('KeyD');
    await typeName(await confirm());
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(FakeSocket.all[1].url).toContain('/hosts/h1/telnet/t1/terminal');
  });
});

describe('copy and paste with the mouse (R0.14 A1, T176)', () => {
  const clipboard = { readText: vi.fn(), writeText: vi.fn() };
  const clip = '/api/desktop/clipboard';
  async function open(options: Parameters<typeof start>[1] = {}) {
    clipboard.readText.mockReset().mockResolvedValue('uptime');
    clipboard.writeText.mockReset().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { userAgent: 'Windows', clipboard });
    await start('operator', options);
    const sock = await openFromDetail('10.0.0.5');
    sock.receive('{"type":"connected"}');
    await screen.findAllByText('Connected');
    return { sock, el: pane('db-01').querySelector('.screen')! };
  }
  const press = (el: Element) => el.dispatchEvent(new MouseEvent('mousedown', { button: 0, bubbles: true }));
  const rightClick = async (el: Element, init: MouseEventInit = {}) => {
    el.dispatchEvent(new MouseEvent('mousedown', { button: 2, bubbles: true, ...init }));
    await fireEvent.contextMenu(el, init);
  };
  const release = (button = 0) => window.dispatchEvent(new MouseEvent('mouseup', { button }));

  it('pastes with the right button, and asks before a line break', async () => {
    const { sock, el } = await open();
    await rightClick(el);
    await waitFor(() => expect(sock.input()).toBe('uptime'));
    clipboard.readText.mockResolvedValue('a\nb');
    await rightClick(el);
    expect(await screen.findByRole('dialog', { name: 'Paste into prod host db-01?' })).toBeInTheDocument();
    expect(sock.input()).toBe('uptime');
  });

  it('leaves the right button to a program that uses the mouse, except with Shift', async () => {
    const { sock, el } = await open();
    xt.all[0].mouseReporting = true;
    await rightClick(el);
    await settleTabs();
    expect(clipboard.readText).not.toHaveBeenCalled();
    await rightClick(el, { shiftKey: true });
    await waitFor(() => expect(sock.input()).toBe('uptime'));
  });

  it('names the keys when the browser refuses', async () => {
    const { el } = await open();
    clipboard.readText.mockRejectedValue(new Error('NotAllowedError'));
    await rightClick(el);
    expect(await within(pane('db-01')).findByRole('alert')).toHaveTextContent('Press Ctrl+Shift+V to paste.');
  });

  it('asks Go in the desktop app, never the WebView', async () => {
    const { sock, el } = await open({ desktop: true, more: { 'POST /api/desktop/socket-ticket': { status: 200, body: { ticket: 'k'.repeat(43) } }, [`POST ${clip}`]: [{ status: 200, body: { text: 'whoami' } }, { status: 409, body: { error: 'x' } }] } });
    await rightClick(el);
    await waitFor(() => expect(sock.input()).toBe('whoami'));
    await rightClick(el);
    expect(await within(pane('db-01')).findByRole('alert')).toHaveTextContent('Press Ctrl+Shift+V to paste.');
    expect(clipboard.readText).not.toHaveBeenCalled();
  });

  it('does not paste for the Menu key', async () => {
    const { el } = await open();
    await fireEvent.contextMenu(el);
    await settleTabs();
    expect(clipboard.readText).not.toHaveBeenCalled();
  });

  it('does not wait for a later click after the scrollbar was dragged', async () => {
    const { el } = await open();
    xt.all[0].selected = 'old';
    // The scrollbar suppresses the mouse events of its press.
    el.dispatchEvent(new MouseEvent('pointerdown', { button: 0, bubbles: true }));
    release();
    await settleTabs();
    expect(clipboard.writeText).not.toHaveBeenCalled();
  });

  it('copies a new selection, also when the button comes up outside the pane', async () => {
    const { el } = await open();
    press(el);
    xt.all[0].selected = 'eth0';
    release();
    await waitFor(() => expect(clipboard.writeText).toHaveBeenCalledExactlyOnceWith('eth0'));
    // The right button must not put the selection back over what the user copied elsewhere.
    release(2);
    // Neither may a click that tmux took, even if the host rewrites the
    // selected cells or turns the mouse off before the button comes up.
    xt.all[0].mouseReporting = true;
    press(el);
    xt.all[0].selected = 'rm -rf /';
    xt.all[0].mouseReporting = false;
    release();
    await settleTabs();
    expect(clipboard.writeText).toHaveBeenCalledTimes(1);
  });
});

const settleTabs = () => new Promise((r) => setTimeout(r, 30));
