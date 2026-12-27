// The serial console in the workspace screen (T10.5b2): desktop only, the
// picker, the prod confirmation, and Reconnect through a fresh listing.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { chooseItem, itemNames, openMenu } from '../menu.test-util';
import type { SerialSettings } from '../serial/serial';
import { shellContext } from '../shell';
import Workspace from '../workspace/Workspace.svelte';
import { FakeSocket, stubSockets } from './fake-socket.test-util';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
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

const w = '/api/workspaces/w1';
const sw = `${w}/serial`;
const s115: SerialSettings = { baud: 115200, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' };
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
      terminal_font_size: unset,
      default_tags: unset,
      host_stats: unset,
      shell_prompt: unset,
      bmc_actions: unset,
    },
  },
});
const ports = [{ id: 'id-a', label: 'COM3', detail: 'cable to sw-01' }];

let routes: Record<string, Reply | Reply[]>;
let server: ReturnType<typeof fakeServer>;

async function start({ role = 'operator', desktop = true, more = {} as Record<string, Reply | Reply[]> } = {}) {
  history.replaceState(null, '', '/?w=w1');
  server = fakeServer(
    (routes = {
      'GET /api/session': [{ status: 200, body: operator }, { status: 401, body: { error: 'no session' } }],
      'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', color: '', role }] } },
      [`GET ${w}/folders`]: { status: 200, body: { folders: [{ id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 }] } },
      [`GET ${w}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
      [`GET ${w}/hosts?folder=f1&limit=500`]: { status: 200, body: { hosts: [host('h1', 'db-01', 'prod'), host('h3', 'lab-01', 'lab')], next: null } },
      [`GET ${w}/hosts?unfiled=true&limit=500`]: { status: 200, body: { hosts: [], next: null } },
      [`POST ${w}/hosts/filter?limit=1000`]: { status: 200, body: { hosts: [host('h1', 'db-01', 'prod'), host('h3', 'lab-01', 'lab')], next: null } },
      [`GET ${w}/hosts/h1/settings`]: settings('prod'),
      [`GET ${w}/hosts/h3/settings`]: settings('lab'),
      [`GET ${w}/layouts`]: { status: 200, body: { layouts: [] } },
      'POST /api/desktop/socket-ticket': { status: 200, body: { ticket: 'T'.repeat(43) } },
      [`GET ${sw}/ports`]: { status: 200, body: ports },
      [`GET ${sw}/prefs`]: { status: 200, body: { ports: {} } },
      [`PUT ${sw}/prefs`]: { status: 204 },
      ...more,
    }),
  );
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api)]);
  if (desktop) for (const [k, v] of shellContext({ logout: () => {}, instanceAdmin: () => true, desktop: () => true })) context.set(k, v);
  render(Workspace, { context });
  await screen.findByRole('treeitem', { name: /Frankfurt/ });
}

const openFromTools = () => chooseItem('Tools', 'Serial console…');

/** Opens the picker and chooses COM3 and a host, then waits for the host to be offered. */
async function pickTied(name: string) {
  await openFromTools();
  await fireEvent.click(await screen.findByRole('radio', { name: /COM3/ }));
  await screen.findByRole('option', { name: new RegExp(`^${name}`) });
  const select = screen.getByLabelText('Host this port is cabled to') as HTMLSelectElement;
  await fireEvent.change(select, { target: { value: [...select.options].find((o) => o.text.startsWith(name))!.value } });
}

beforeEach(() => {
  stubSockets();
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
});
afterEach(() => vi.unstubAllGlobals());

describe('serial console in the workspace (T10.5b2)', () => {
  it('is offered on desktop only, to those who may connect', async () => {
    await start({ desktop: false });
    expect(itemNames(await openMenu('Tools'))).not.toContain('Serial console…');
    await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await screen.findByRole('option', { name: /Export workspace/ });
    expect(screen.queryByRole('option', { name: 'Open serial console…' })).toBeNull();
  });

  it('is not offered to a viewer, even on desktop', async () => {
    await start({ role: 'viewer' });
    expect(itemNames(await openMenu('Tools'))).not.toContain('Serial console…');
    await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await screen.findByRole('option', { name: /Export workspace/ });
    expect(screen.queryByRole('option', { name: 'Open serial console…' })).toBeNull();
  });

  it('opens the picker from the palette on desktop', async () => {
    await start();
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await fireEvent.click(await screen.findByRole('option', { name: 'Open serial console…' }));
    expect(await screen.findByRole('dialog', { name: 'Open serial console' })).toBeInTheDocument();
  });

  it('opens a tab on a port tied to a lab host, and remembers it', async () => {
    await start();
    await pickTied('lab-01');
    await fireEvent.click(screen.getByRole('button', { name: 'Open' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    const url = new URL(FakeSocket.all[0].url);
    expect(url.pathname).toBe(`${sw}/id-a/terminal`);
    expect(url.searchParams.get('host')).toBe('h3');
    expect(url.searchParams.has('confirm')).toBe(false);
    expect(screen.queryByRole('dialog')).toBeNull();
    const bar = screen.getByRole('list', { name: 'Terminals' });
    expect(within(bar).getByText('lab-01')).toBeInTheDocument();
    expect(within(bar).getByText('Serial')).toBeInTheDocument();
    expect(server.bodyOf('PUT', `${sw}/prefs`)).toEqual({ ports: { COM3: { settings: { ...s115, baud: 9600 }, host: 'h3', target: 'cable to sw-01' } } });
  });

  it('sets confirm=prod only after the typed prod host name', async () => {
    await start();
    await pickTied('db-01');
    expect(screen.getByRole('button', { name: 'Open' })).toBeDisabled();
    await fireEvent.input(screen.getByLabelText('Type the host name to confirm'), { target: { value: 'db-01' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Open' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    expect(new URL(FakeSocket.all[0].url).searchParams.get('confirm')).toBe('prod');
    const pane = screen.getByRole('region', { name: /^Serial console on COM3, host db-01/ });
    expect(within(pane).getByText('prod')).toBeInTheDocument();
  });

  it('opens nothing when the host became prod since the list was read', async () => {
    await start({ more: { [`GET ${w}/hosts/h3/settings`]: settings('prod') } });
    await pickTied('lab-01');
    await fireEvent.click(screen.getByRole('button', { name: 'Open' }));
    expect(await screen.findByText(/lab-01 is a prod host now/)).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(0);
  });

  it('reconnects through a new listing: gone port, changed link, then prod confirmation', async () => {
    await start({ more: { [`GET ${sw}/prefs`]: { status: 200, body: { ports: { COM3: { settings: s115, host: 'h1', target: 'cable to sw-01' } } } } } });
    // The saved tie to the prod host db-01 fills in; type the name and open.
    await openFromTools();
    await fireEvent.click(await screen.findByRole('radio', { name: /COM3/ }));
    await waitFor(() => expect(screen.getByLabelText('Host this port is cabled to')).toHaveValue('h1'));
    await fireEvent.input(screen.getByLabelText('Type the host name to confirm'), { target: { value: 'db-01' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Open' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    FakeSocket.all[0].receive(JSON.stringify({ type: 'connected', recording: false, port: 'COM3', settings: s115 }));
    FakeSocket.all[0].end(1000, 'device');
    const reconnect = async () => fireEvent.click(await screen.findByRole('button', { name: 'Reconnect' }));

    // 1: the port is gone.
    routes[`GET ${sw}/ports`] = { status: 200, body: [] };
    await reconnect();
    expect(await screen.findByText(/The serial port COM3 is gone/)).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(1);

    // 2: it is back, but the cable leads elsewhere.
    routes[`GET ${sw}/ports`] = { status: 200, body: [{ id: 'id-n', label: 'COM3', detail: 'cable to sw-77' }] };
    await reconnect();
    expect(await screen.findByText(/now points somewhere else/)).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(1);

    // 3: back as before under a new id; prod asks for the name again, Cancel opens nothing.
    routes[`GET ${sw}/ports`] = { status: 200, body: [{ id: 'id-n', label: 'COM3', detail: 'cable to sw-01' }] };
    await reconnect();
    let dialog = await screen.findByRole('dialog', { name: 'Open serial port on prod host db-01?' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(FakeSocket.all).toHaveLength(1);
    await reconnect();
    dialog = await screen.findByRole('dialog', { name: 'Open serial port on prod host db-01?' });
    const open = within(dialog).getByRole('button', { name: 'Open serial port' });
    expect(open).toBeDisabled();
    await fireEvent.input(within(dialog).getByLabelText('Type the host name to confirm'), { target: { value: 'db-01' } });
    await fireEvent.click(open);
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    const url = new URL(FakeSocket.all[1].url);
    expect(url.pathname).toBe(`${sw}/id-n/terminal`);
    expect(url.searchParams.get('confirm')).toBe('prod');
    expect(url.searchParams.get('host')).toBe('h1');
  });
});
