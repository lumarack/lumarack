import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import Workspace from '../workspace/Workspace.svelte';
import { FakeSocket, stubSockets } from './fake-socket.test-util';

const nav = vi.hoisted(() => ({ replaceState: vi.fn(), pushState: vi.fn() }));
vi.mock('$app/navigation', () => nav);

/** xterm itself needs WebGL; these tests drive a stand-in with the same surface. */
interface FakeXterm {
  written: Uint8Array[];
  data?: (d: string) => void;
  key?: (e: KeyboardEvent) => boolean;
  dispose: () => void;
}
const xt = vi.hoisted(() => ({ all: [] as FakeXterm[], webgl: true }));
vi.mock('./xterm', () => ({
  webglSupported: () => xt.webgl,
  createXterm: async () => {
    const t = {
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
const settings = (env: string): Reply => ({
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
      default_tags: unset,
    },
  },
});
const detail = (id: string, name: string, env: string, ep: string, address: string): Reply => ({
  status: 200,
  body: {
    host: { ...host(id, name, env), notes: '' },
    endpoints: [{ id: ep, hostId: id, kind: 'ssh', address, port: 22, driver: '', tlsFingerprint: '' }],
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

async function start(role = 'operator', { treeEnv = 'prod', onUnauthorized = () => {} } = {}) {
  history.replaceState(null, '', '/?w=w1&host=h1');
  fakeServer({
    'GET /api/session': [{ status: 200, body: operator }, { status: 401, body: { error: 'no session' } }],
    'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', color: '', role }] } },
    [`GET ${ws}/folders`]: { status: 200, body: { folders: [{ id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 }] } },
    [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
    [`GET ${ws}/hosts?folder=f1&limit=500`]: { status: 200, body: { hosts: [host('h1', 'db-01', treeEnv), host('h3', 'lab-01', 'lab')], next: null } },
    [`GET ${ws}/hosts?unfiled=true&limit=500`]: { status: 200, body: { hosts: [], next: null } },
    [`GET ${ws}/hosts/h1`]: detail('h1', 'db-01', 'prod', 'e1', '10.0.0.5'),
    [`GET ${ws}/hosts/h1/settings`]: settings('prod'),
    [`GET ${ws}/hosts/h1/endpoints/e1/host-key`]: hostKey('h1', 'db-01', 'e1'),
    [`GET ${ws}/hosts/h3`]: detail('h3', 'lab-01', 'lab', 'e3', '10.0.3.5'),
    [`GET ${ws}/hosts/h3/settings`]: settings('lab'),
    [`GET ${ws}/hosts/h3/endpoints/e3/host-key`]: hostKey('h3', 'lab-01', 'e3'),
  });
  const api = new Api(onUnauthorized);
  await api.session();
  render(Workspace, { context: apiContext(api) });
  await within(aside()).findByText('10.0.0.5:22');
}

const aside = () => screen.getByRole('complementary', { name: 'Detail' });
const pane = (name: string) => screen.getByRole('region', { name: `Terminal on ${name}` });
const bar = () => screen.getByRole('list', { name: 'Terminals' });

/** Opens a terminal from the detail panel and waits for its socket. */
async function openFromDetail(address: string) {
  const n = FakeSocket.all.length;
  await fireEvent.click(within(aside()).getByRole('button', { name: `Open terminal on ${address}:22` }));
  await waitFor(() => expect(FakeSocket.all).toHaveLength(n + 1));
  return FakeSocket.all[n];
}

async function selectLab() {
  await fireEvent.click(screen.getByRole('treeitem', { name: /lab-01/ }));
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
    expect(await screen.findByRole('option', { name: /Toggle light/ })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /Open terminal/ })).not.toBeInTheDocument();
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
    expect(prod.controls()).toEqual([]);
    expect(xt.all[0].key!(new KeyboardEvent('keydown', { key: 'a' }))).toBe(true);
    expect(prod.controls()).toEqual([{ type: 'active' }]);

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
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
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
