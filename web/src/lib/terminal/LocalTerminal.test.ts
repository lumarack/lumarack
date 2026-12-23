// The local terminal (R0.11): desktop only, nothing connects without a
// click, its socket takes a size only, and MultiExec never takes it on its
// own.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import LocalSetting from '../local/LocalSetting.svelte';
import { shellsOf } from '../local/local';
import { chooseItem, itemNames, openMenu } from '../menu.test-util';
import { shellContext } from '../shell';
import Workspace from '../workspace/Workspace.svelte';
import { FakeSocket, stubSockets } from './fake-socket.test-util';
import { lastSessionOf, sessionTabs } from './last-session';
import { restoreTabs, savedTabsOf, snapshot } from './layouts';
import { UserSettings } from '../settings/store.svelte';
import { Recovery } from './recovery.svelte';
import { TerminalTabs } from './tabs.svelte';
import Terminals from './Terminals.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
const xt = vi.hoisted(() => ({ all: [] as { data?: (d: string) => void; key?: (e: KeyboardEvent) => boolean }[] }));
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
      paste() {},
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
    };
    xt.all.push(t);
    return t;
  },
}));

const w = '/api/workspaces/w1';
const shells: Reply = {
  status: 200,
  body: { enabled: true, elevated: false, shells: [{ id: 'cmd', label: 'CMD' }] },
};
const off: Reply = { status: 200, body: { enabled: false, elevated: false, shells: [] } };

let server: ReturnType<typeof fakeServer>;

async function context(routes: Record<string, Reply | Reply[]>, desktop = true) {
  server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    'POST /api/desktop/socket-ticket': { status: 200, body: { ticket: 'T'.repeat(43) } },
    ...routes,
  });
  const api = new Api(() => {});
  await api.session();
  const ctx = new Map<symbol, unknown>([...apiContext(api)]);
  if (desktop) for (const [k, v] of shellContext({ logout: () => {}, instanceAdmin: () => true, desktop: () => true })) ctx.set(k, v);
  return { api, ctx };
}

const askedForLocal = () => server.calls.some((c) => c.path.includes('local'));

beforeEach(() => {
  stubSockets();
  xt.all = [];
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
});
afterEach(() => vi.unstubAllGlobals());

async function workspace(desktop: boolean, list: Reply | Reply[] = shells, more: Record<string, Reply> = {}) {
  history.replaceState(null, '', '/?w=w1');
  const { ctx } = await context(
    {
      'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', color: '', role: 'operator' }] } },
      [`GET ${w}/folders`]: { status: 200, body: { folders: [{ id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 }] } },
      [`GET ${w}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
      [`GET ${w}/layouts`]: { status: 200, body: { layouts: [] } },
      [`GET ${w}/local/shells`]: list,
      ...more,
    },
    desktop,
  );
  render(Workspace, { context: ctx });
  await screen.findByRole('treeitem', { name: /Frankfurt/ });
}

const openPalette = async () => {
  await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
  await screen.findByRole('option', { name: /Export workspace/ });
};

describe('local terminal in the workspace (R0.11)', () => {
  it('shows and asks for nothing on the web', async () => {
    await workspace(false);
    await openPalette();
    expect(screen.queryByRole('option', { name: /local terminal/i })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Local terminal' })).toBeNull();
    expect(askedForLocal()).toBe(false);
  });

  it('shows no shell on the desktop while it is off, only a way to turn them on', async () => {
    await workspace(true, off);
    await openPalette();
    expect(screen.queryByRole('option', { name: /local terminal/i })).toBeNull();
    await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(itemNames(await openMenu('New tab'))).toEqual(['Turn on local terminals…', 'Other host…']);
  });

  it('turns local terminals on through the system dialog, then offers the shells', async () => {
    await workspace(true, [off, shells], { 'PUT /api/desktop/local-terminal': { status: 200, body: { enabled: true, elevated: false } } });
    await chooseItem('New tab', 'Turn on local terminals…');
    await waitFor(() => expect(server.calls.filter((c) => c.path.endsWith('/local/shells'))).toHaveLength(2));
    expect(server.bodyOf('PUT', '/api/desktop/local-terminal')).toEqual({ enabled: true });
    await waitFor(async () => {
      const names = itemNames(await openMenu('New tab'));
      await fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });
      expect(names[0]).toBe('CMD');
    });
    expect(FakeSocket.all).toHaveLength(0);
  });

  it('says why when turning them on is refused', async () => {
    await workspace(true, off, { 'PUT /api/desktop/local-terminal': { status: 409, body: { error: 'Local terminals stay off.', code: 'declined' } } });
    await chooseItem('New tab', 'Turn on local terminals…');
    expect(await screen.findByText('Local terminals stay off.')).toBeInTheDocument();
  });

  it('lists the last used shell first', async () => {
    await workspace(true, {
      status: 200,
      body: { enabled: true, elevated: false, shells: [{ id: 'cmd', label: 'CMD' }, { id: 'pwsh', label: 'PowerShell' }] },
    });
    await screen.findByRole('button', { name: 'New tab' });
    await chooseItem('New tab', 'PowerShell');
    expect(localStorage.getItem('lumarack-last-shell')).toBe('pwsh');
    expect(itemNames(await openMenu('New tab')).slice(0, 2)).toEqual(['PowerShell', 'CMD']);
    localStorage.clear();
  });

  it('duplicates a local tab with the same shell', async () => {
    await workspace(true);
    await screen.findByRole('button', { name: 'New tab' });
    await chooseItem('New tab', 'CMD');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    await fireEvent.keyDown(window, { code: 'KeyD', altKey: true, shiftKey: true });
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(new URL(FakeSocket.all[1].url).pathname).toBe(`${w}/local/cmd/terminal`);
    expect(within(screen.getByRole('list', { name: 'Terminals' })).getAllByRole('listitem')).toHaveLength(2);
  });

  it('opens a shell with a size only, and marks it as this computer', async () => {
    await workspace(true);
    await screen.findByRole('button', { name: 'New tab' });
    expect(FakeSocket.all).toHaveLength(0);
    await chooseItem('New tab', 'CMD');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    const url = new URL(FakeSocket.all[0].url);
    expect(url.pathname).toBe(`${w}/local/cmd/terminal`);
    expect([...url.searchParams.keys()].sort()).toEqual(['cols', 'prompt', 'rows']);
    expect(url.searchParams.get('prompt')).toBe('powerline');
    FakeSocket.all[0].receive(JSON.stringify({ type: 'connected', recording: false, shell: 'CMD', elevated: true }));
    const pane = await screen.findByRole('region', { name: 'Local terminal CMD on this computer, Administrator' });
    expect(within(pane).getByText('This computer')).toBeInTheDocument();
    expect(within(pane).queryByText('no env')).toBeNull();
    const bar = screen.getByRole('list', { name: 'Terminals' });
    expect(within(bar).getByText('Administrator')).toBeInTheDocument();
    // It ends and stays ended until the user's click.
    FakeSocket.all[0].end(1000, 'remote_exit');
    expect(await screen.findByRole('button', { name: 'Open again' })).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(1);
    // The plus button after the tabs offers the shell again, and the palette beside this pane.
    expect(itemNames(await openMenu('New tab'))).toContain('CMD');
    await fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' });
    await openPalette();
    expect(screen.getByRole('option', { name: /CMD beside CMD/ })).toBeInTheDocument();
  });
});

const localTarget = { workspace: 'w1', hostId: '', hostName: 'CMD', environment: null, endpointId: 'cmd', endpoint: 'CMD' };
const local = { shellId: 'cmd', label: 'CMD', elevated: false };

describe('saved local panes (R0.11)', () => {
  it('keeps the kind and the shell id only', () => {
    const tabs = new TerminalTabs();
    tabs.open(localTarget, 'local', { local });
    expect(snapshot(tabs, 'w1')).toEqual([{ root: { pane: { kind: 'local', shell: 'cmd' } } }]);
    expect(sessionTabs(tabs)).toEqual([{ root: { pane: { workspace: 'w1', kind: 'local', shell: 'cmd' } } }]);
  });

  it('refuses a host, an endpoint or a bad shell id', () => {
    for (const pane of [
      { kind: 'local', shell: '../cmd' },
      { kind: 'local', shell: 'cmd', host: 'h1' },
      { kind: 'local', shell: 'cmd', endpoint: 'e1' },
    ]) {
      expect(savedTabsOf([{ root: { pane } }])).toBeNull();
      expect(lastSessionOf({ windows: [{ tabs: [{ root: { pane: { workspace: 'w1', ...pane } } }] }] })).toBeNull();
    }
  });

  it('restores disconnected, names a shell that is gone, and connects nothing', async () => {
    const { api } = await context({ [`GET ${w}/local/shells`]: shells });
    const tabs = new TerminalTabs();
    const saved = [{ root: { pane: { kind: 'local' as const, shell: 'cmd' } } }, { root: { pane: { kind: 'local' as const, shell: 'wsl-gone' } } }];
    const out = await restoreTabs(api, tabs, 'w1', saved, true);
    expect(tabs.panes.map((p) => [p.kind, p.disconnected])).toEqual([['local', true]]);
    expect(out.notes).toEqual(['The shell "wsl-gone" is not on this computer any more.']);
    expect(FakeSocket.all).toHaveLength(0);
  });

  it('restores nothing local, and asks nothing, outside the desktop main window', async () => {
    const { api } = await context({});
    const tabs = new TerminalTabs();
    const out = await restoreTabs(api, tabs, 'w1', [{ root: { pane: { kind: 'local', shell: 'cmd' } } }]);
    expect(tabs.panes).toHaveLength(0);
    expect(out).toEqual({ tabs: 0, dropped: 0, notes: [] });
    expect(askedForLocal()).toBe(false);
  });

  it('drops entries of the shells answer that break a bound', () => {
    expect(shellsOf({ enabled: true, elevated: false, shells: [{ id: 'A/B', label: 'x' }, { id: 'ok', label: 'OK' }] })?.shells).toEqual([
      { id: 'ok', label: 'OK' },
    ]);
  });
});

describe('recovering a local pane (R0.11)', () => {
  const stored: Reply = { status: 200, body: { session: { windows: [{ tabs: [{ root: { pane: { workspace: 'w1', kind: 'local', shell: 'cmd' } } }] }] } } };

  async function recovery(desktop: boolean) {
    const { api } = await context({
      'GET /api/prefs': { status: 200, body: { settings: {} } },
      'GET /api/prefs/last-session': stored,
      'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'A', color: '', role: 'operator' }] } },
      [`GET ${w}/local/shells`]: shells,
    });
    const tabs = new TerminalTabs();
    const r = new Recovery(api, new UserSettings(null), {
      desktop,
      tabs,
      reconnectTelnet: () => {},
      reconnectSerial: () => {},
      openWindows: () => {},
      placements: async () => new Map(),
    });
    await r.check();
    return { r, tabs };
  }

  it('brings it back disconnected', async () => {
    const { r, tabs } = await recovery(true);
    expect(r.offer?.panes.map((p) => p.name)).toEqual(['CMD']);
    await r.recover();
    expect(tabs.panes.map((p) => [p.kind, p.disconnected, p.local?.shellId])).toEqual([['local', true, 'cmd']]);
    expect(FakeSocket.all).toHaveLength(0);
    r.stop();
  });

  it('offers and asks nothing of it on the web', async () => {
    const { r } = await recovery(false);
    expect(r.offer).toBeNull();
    expect(askedForLocal()).toBe(false);
    r.stop();
  });
});

const g = /^[A-Za-z0-9_-]{22}$/;
const ssh = { workspace: 'w1', hostId: 'h1', hostName: 'db-01', environment: 'lab' as const, endpointId: 'e1', endpoint: '10.0.0.1:22' };
const lines = `POST ${w}/multiexec/lines`;
const sent: Reply = { status: 200, body: { members: [{ connection: 'c1', hostId: 'h1', result: 'sent' }] } };

/** One SSH pane and one local pane, both connected. */
async function panes(answers: Reply[]) {
  const { ctx } = await context({ [lines]: answers });
  const tabs = new TerminalTabs();
  const first = tabs.open(ssh);
  tabs.split(first.focused, 'right', localTarget, 'local', { local });
  render(Terminals, { props: { tabs, isShortcut: () => false, onShowHostKey: () => {}, canBroadcast: true }, context: ctx });
  await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
  const host = FakeSocket.all.find((s) => s.url.includes('/hosts/'))!;
  const here = FakeSocket.all.find((s) => s.url.includes('/local/'))!;
  host.receive('{"type":"connected","recording":false}');
  here.receive('{"type":"connected","recording":false,"shell":"CMD","elevated":false}');
  return { tabs, host, here };
}

/** Starts a group from the picker; with addLocal the local pane is ticked. */
async function broadcast(host: FakeSocket, addLocal: boolean) {
  await fireEvent.click(await screen.findByRole('button', { name: 'MultiExec…' }));
  const dialog = await screen.findByRole('dialog', { name: 'Broadcast to terminals' });
  const box = within(dialog).getByRole('checkbox', { name: /CMD/ });
  expect(box).not.toBeChecked();
  if (addLocal) await fireEvent.click(box);
  await fireEvent.click(within(dialog).getByRole('button', { name: /^Broadcast to \d/ }));
  const join = host.controls().find((m) => m.type === 'group')!;
  expect(join.group).toMatch(g);
  host.receive(JSON.stringify({ type: 'group', group: join.group, state: 'joined', live: false }));
}

async function send(line: string) {
  await fireEvent.input(await screen.findByLabelText('Line for every terminal'), { target: { value: line } });
  await fireEvent.click(screen.getByRole('button', { name: 'Send line' }));
}

describe('MultiExec with a local terminal (R0.11)', () => {
  it('leaves it out unless the user adds it', async () => {
    const { host, here } = await panes([sent]);
    await broadcast(host, false);
    await send('uptime');
    await screen.findByText(/Sent to 1 of 1 terminal\./);
    expect(here.input()).toBe('');
  });

  it('types the line only after the server took it, and never joins over its socket', async () => {
    const { host, here } = await panes([
      { status: 400, body: { error: 'Refused.', code: 'invalid' } },
      { status: 409, body: { error: 'Destructive.', code: 'confirm_destructive' } },
      sent,
    ]);
    await broadcast(host, true);
    await send('rm -rf /tmp/x');
    await screen.findByText('Refused.');
    expect(here.input()).toBe('');
    await send('rm -rf /tmp/x');
    const confirm = await screen.findByRole('dialog', { name: /Send a destructive line to 2 terminals/ });
    expect(here.input()).toBe('');
    await fireEvent.click(within(confirm).getByRole('button', { name: 'Send to 2 terminals' }));
    await waitFor(() => expect(here.input()).toBe('rm -rf /tmp/x\r'));
    expect(here.controls().filter((m) => m.type === 'group' || m.type === 'live')).toEqual([]);
    expect(here.mirrored()).toBe('');
  });

  it('types nothing when no server terminal took the line, or once removed', async () => {
    const { host, here } = await panes([{ status: 200, body: { members: [{ connection: 'c1', hostId: 'h1', result: 'refused' }] } }, sent]);
    await broadcast(host, true);
    await send('uptime');
    await screen.findByText(/did not take it/);
    expect(here.input()).toBe('');
    await fireEvent.click(screen.getByRole('button', { name: 'Remove CMD on this computer from the broadcast' }));
    await send('uptime');
    await screen.findByText(/Sent to 1 of 1 terminal\./);
    expect(here.input()).toBe('');
  });

  it('fans live keystrokes out as typed input, and stops with the broadcast', async () => {
    const { tabs, host, here } = await panes([sent]);
    await broadcast(host, true);
    const join = host.controls().find((m) => m.type === 'group')!;
    host.receive(JSON.stringify({ type: 'live', group: join.group, on: true }));
    const from = tabs.panes.find((p) => p.kind === 'terminal')!.id;
    tabs.broadcast.mirror(from, 'ls');
    expect(here.input()).toBe('ls');
    expect(here.mirrored()).toBe('');
    // And the other way: typed in the added pane, it reaches the server member.
    tabs.broadcast.mirror(tabs.panes.find((p) => p.kind === 'local')!.id, 'q');
    expect(host.mirrored()).toBe('q');
    expect(here.input()).toBe('ls');
    tabs.broadcast.stop();
    tabs.broadcast.mirror(from, 'x');
    expect(here.input()).toBe('ls');
  });

  it('offers no group of local terminals alone', async () => {
    const { tabs } = await panes([sent]);
    const here = tabs.panes.find((p) => p.kind === 'local')!;
    tabs.broadcast.start([here.id], 'w1', false);
    expect(tabs.broadcast.id).toBeNull();
  });
});

describe('local terminal setting (R0.11)', () => {
  it('waits for the dialog without a time limit and keeps off when declined', async () => {
    const { ctx } = await context({
      'GET /api/desktop/local-terminal': { status: 200, body: { enabled: false, elevated: false } },
      'PUT /api/desktop/local-terminal': { status: 409, body: { error: 'Local terminals stay off.', code: 'declined' } },
    });
    const timeout = vi.spyOn(AbortSignal, 'timeout');
    render(LocalSetting, { context: ctx });
    const turnOn = await screen.findByRole('button', { name: 'Turn on' });
    expect(screen.queryByRole('checkbox')).toBeNull();
    timeout.mockClear();
    await fireEvent.click(turnOn);
    expect(await screen.findByText('Local terminals stay off.')).toBeInTheDocument();
    expect(timeout).not.toHaveBeenCalled();
    expect(screen.getByText('Local terminals are off.')).toBeInTheDocument();
    timeout.mockRestore();
  });
});
