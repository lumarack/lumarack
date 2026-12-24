// "Move to own tab" and "Unsplit all" (R0.14 A7): panes move between tabs,
// still the same pane, terminal and socket.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator } from '../fake-server.test-util';
import { itemNames } from '../menu.test-util';
import { shellContext } from '../shell';
import { FakeSocket, stubSockets } from './fake-socket.test-util';
import { sessionTabs } from './last-session';
import { maxTabs, paneIds, TerminalTabs } from './tabs.svelte';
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
    paste() {},
    dispose() {},
    setHighlightRules() {},
    setHighlighting() {},
    setFontSize() {},
    cols: 80,
    rows: 24,
  }),
}));

const target = (n: number) => ({ workspace: 'w1', hostId: `h${n}`, hostName: `web-0${n}`, environment: 'lab' as const, endpointId: `e${n}`, endpoint: `10.0.0.${n}:22` });
const layouts = (t: TerminalTabs) => t.tabs.map((tab) => paneIds(tab.layout));

/** One tab of three panes, the last focused, named. */
function split() {
  const tabs = new TerminalTabs();
  const tab = tabs.open(target(1));
  const b = tabs.split(tab.focused, 'right', target(2))!;
  const c = tabs.split(b.id, 'bottom', target(3))!;
  tabs.rename(tab.id, 'mine');
  return { tabs, tab, ids: [tabs.panes[0].id, b.id, c.id] };
}

describe('moving panes out of a tab', () => {
  it('moves one pane to a tab right after, in front, and keeps the pane', () => {
    const { tabs, tab, ids } = split();
    const after = tabs.open(target(4));
    tabs.active = tab.id;
    const pane = tabs.pane(ids[1]);
    expect(tabs.movePaneOut(ids[1])).toBe(true);
    expect(layouts(tabs)).toEqual([[ids[0], ids[2]], [ids[1]], paneIds(after.layout)]);
    expect(tabs.pane(ids[1])).toBe(pane);
    expect(tabs.active).toBe(tabs.tabs[1].id);
    expect(tabs.tabs[0].focused).toBe(ids[2]);
    expect(tabs.panes.map((p) => p.id).slice(0, 3)).toEqual(ids);
  });

  it('unsplits into one tab per pane, in layout order, the front one on the focused pane', () => {
    const { tabs, tab, ids } = split();
    const after = tabs.open(target(4));
    tabs.active = tab.id;
    expect(tabs.unsplit(tab.id)).toBe(true);
    expect(layouts(tabs)).toEqual([...ids.map((id) => [id]), paneIds(after.layout)]);
    expect(tabs.tabs[0].label).toBe('mine');
    expect(tabs.tab(tabs.active)?.focused).toBe(ids[2]);
    // The last session is saved as the tabs now are.
    expect(sessionTabs(tabs).map((t) => ('pane' in t.root ? t.root.pane.host : 'split'))).toEqual(['h1', 'h2', 'h3', 'h4']);
  });

  it('refuses a single pane, a maximized one and more than the tab limit, saying why', () => {
    const { tabs, tab, ids } = split();
    tabs.maximized = ids[0];
    expect(tabs.movePaneOut(ids[0])).toBe(false);
    expect(tabs.notice).toBe('Exit full screen first.');
    tabs.maximized = null;
    while (tabs.tabs.length < maxTabs - 1) tabs.open(target(5));
    expect(tabs.unsplit(tab.id)).toBe(false);
    expect(tabs.notice).toMatch(/At most 32 tabs/);
    expect(tabs.movePaneOut(ids[0])).toBe(true);
    expect(tabs.tabs).toHaveLength(maxTabs);
    expect(tabs.movePaneOut(ids[1])).toBe(false);
    expect(tabs.movePaneOut(ids[0])).toBe(false);
    expect(tabs.notice).toBe('The pane is already alone in its tab.');
  });
});

describe('the pane header and tab menu', () => {
  beforeEach(() => {
    stubSockets();
    vi.stubGlobal(
      'ResizeObserver',
      class {
        observe() {}
        disconnect() {}
      },
    );
  });
  afterEach(() => vi.unstubAllGlobals());

  async function start(kind: 'out' | 'back' = 'out') {
    fakeServer({ 'GET /api/session': { status: 200, body: operator } });
    const api = new Api(() => {});
    await api.session();
    const context = new Map<symbol, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => false, desktop: () => false })]);
    const made = split();
    render(Terminals, {
      props: { tabs: made.tabs, isShortcut: () => false, onShowHostKey: () => {}, move: { kind, can: () => false, run: () => {} } },
      context,
    });
    await waitFor(() => expect(FakeSocket.all).toHaveLength(3));
    return made;
  }

  const region = (name: string) => screen.getByRole('region', { name: `Terminal on ${name}` });

  it('moves and unsplits without a new or closed socket, keeping the screen', async () => {
    const { tabs } = await start();
    const sockets = [...FakeSocket.all];
    const nodes = ['web-01', 'web-02', 'web-03'].map((n) => region(n).querySelector('.screen'));
    await fireEvent.click(within(region('web-02')).getByRole('button', { name: 'Move to own tab: pane on web-02' }));
    expect(tabs.tabs).toHaveLength(2);
    await fireEvent.click(within(region('web-01')).getByRole('button', { name: /^Unsplit all/ }));
    expect(tabs.tabs).toHaveLength(3);
    expect(['web-01', 'web-02', 'web-03'].map((n) => region(n).querySelector('.screen'))).toEqual(nodes);
    expect(FakeSocket.all).toEqual(sockets);
    expect(sockets.map((s) => s.closedWith)).toEqual([undefined, undefined, undefined]);
    // A lone pane offers neither.
    expect(screen.queryByRole('button', { name: /^(Move to own tab|Unsplit all)/ })).not.toBeInTheDocument();
  });

  it('offers both in the menu of a split tab', async () => {
    const { tabs } = await start();
    const pick = screen.getByRole('button', { name: /^mine/ });
    await fireEvent.contextMenu(pick);
    const menu = screen.getByRole('menu');
    expect(itemNames(menu)).toEqual(expect.arrayContaining(['Move to own tab', 'Unsplit all']));
    await fireEvent.click(within(menu).getByRole('menuitem', { name: 'Unsplit all' }));
    expect(tabs.tabs).toHaveLength(3);
    expect(FakeSocket.all).toHaveLength(3);
  });

  it('offers neither in a pop-out window', async () => {
    await start('back');
    expect(screen.queryByRole('button', { name: /^(Move to own tab|Unsplit all)/ })).not.toBeInTheDocument();
    await fireEvent.contextMenu(screen.getByRole('button', { name: /^mine/ }));
    expect(itemNames(screen.getByRole('menu'))).not.toContain('Unsplit all');
  });
});
