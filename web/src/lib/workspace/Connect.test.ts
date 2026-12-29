// Opening a host: a click or Enter selects it and connects, by what it has.
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { chooseItem, itemNames } from '../menu.test-util';
import { FakeSocket, stubSockets } from '../terminal/fake-socket.test-util';
import {
  bar,
  detailPane,
  hostRow,
  item,
  listed,
  menu,
  openUnfiled,
  press,
  rowButton,
  settle,
  specs,
  start,
  stubOpen,
  tabsSection,
  ticketPath,
  ticketURL,
  unfiledPath,
  ws,
  type Options,
} from './connect.test-util';

const termFocus = vi.hoisted(() => vi.fn());
vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
vi.mock('../terminal/xterm', () => ({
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
    paste() {},
    onResize() {},
    onLost() {},
    fit() {},
    focus: termFocus,
    setFontSize() {},
    dispose() {},
    setHighlightRules() {},
    setHighlighting() {},
    cols: 80,
    rows: 24,
  }),
}));

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  stubSockets();
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function ready(options: Options = {}) {
  const tab = stubOpen();
  const started = await start(options);
  await openUnfiled();
  return { ...tab, ...started };
}

const click = (name: string, init: MouseEventInit = {}) => fireEvent.click(hostRow(name), { detail: 1, ...init });
const socket = async (n: number) => {
  await waitFor(() => expect(FakeSocket.all).toHaveLength(n));
  return FakeSocket.all[n - 1];
};
const posts = (server: { writes: () => { path: string }[] }) => server.writes().map((c) => c.path).filter((p) => p.endsWith('/bmc-ticket'));
/** How often a host was read: the detail panel reads it once, opening it once more. */
const reads = (server: { calls: { path: string }[] }, id: string) => server.calls.filter((c) => c.path === `${ws}/hosts/${id}`).length;

describe('a host with SSH', () => {
  it('opens a terminal on a click, and shows that pane again instead of a second one', async () => {
    const { open } = await ready();
    await click('db-01');
    expect((await socket(1)).url).toContain('/hosts/h1/endpoints/e1/terminal');
    expect(hostRow('db-01')).toHaveAttribute('aria-selected', 'true');
    await click('multi-01');
    await socket(2);
    await click('db-01');
    await settle();
    expect(FakeSocket.all).toHaveLength(2);
    // Already in front: the keyboard still goes back to the terminal.
    termFocus.mockClear();
    await click('db-01');
    await waitFor(() => expect(termFocus).toHaveBeenCalledOnce());
    expect(within(bar()).getByRole('button', { name: /^db-01/ })).toHaveAttribute('aria-current', 'true');
    expect(open).not.toHaveBeenCalled();
  });

  it.each(['unset', 'terminal'] as const)('hostClick %s: a double click opens one session, however slowly the host is read', async (hostClick) => {
    const { server } = await ready({ hostClick });
    // The panel's read of the selected host, and the connection's, answer late.
    const real = globalThis.fetch;
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    vi.stubGlobal('fetch', async (...args: Parameters<typeof fetch>) => {
      await held;
      return real(...args);
    });
    await click('db-01');
    await click('db-01', { detail: 2 });
    release();
    await socket(1);
    await settle();
    expect(FakeSocket.all).toHaveLength(1);
    expect(within(bar()).getAllByRole('button', { name: /^db-01/ })).toHaveLength(1);
    expect(server.writes().filter((c) => c.path === `${ws}/recent`).length).toBeLessThanOrEqual(1);
  });

  it('opens on Enter; Space only selects', async () => {
    const { server } = await ready();
    await press(hostRow('db-01'), ' ');
    expect(hostRow('db-01')).toHaveAttribute('aria-selected', 'true');
    await settle();
    expect(FakeSocket.all).toHaveLength(0);
    expect(reads(server, 'h1')).toBe(1);
    await press(hostRow('db-01'), 'Enter');
    await socket(1);
  });

  it('opens one terminal for two quick clicks, and none for a double or modifier click', async () => {
    const { server } = await ready();
    for (const init of [{ detail: 2 }, { ctrlKey: true }, { metaKey: true }, { shiftKey: true }]) await click('db-01', init);
    await settle();
    expect(FakeSocket.all).toHaveLength(0);
    expect(reads(server, 'h1')).toBe(1);
    void click('db-01');
    void click('db-01');
    await socket(1);
    await settle();
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('with a BMC too opens the terminal, and the panel from the row button', async () => {
    const { open, tab, server } = await ready();
    await click('both-01');
    expect((await socket(1)).url).toContain('/hosts/h3/endpoints/e3/terminal');
    expect(open).not.toHaveBeenCalled();
    await fireEvent.click(rowButton('both-01', 'Open BMC panel of both-01'));
    await waitFor(() => expect(tab.location.replace).toHaveBeenCalledWith(ticketURL));
    expect(posts(server)).toEqual([ticketPath('both-01')]);
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('has a row button only with both kinds', async () => {
    await ready();
    for (const name of ['db-01', 'bmc-01', 'multi-01', 'none-01']) {
      expect(within(hostRow(name)).queryByRole('button', { name: `Open BMC panel of ${name}` })).toBeNull();
    }
  });

  it('opens the first of several endpoints, and the others from the menu', async () => {
    await ready();
    await click('multi-01');
    expect((await socket(1)).url).toContain('/endpoints/e5/terminal');
    await chooseItem('Actions for multi-01', 'Open new terminal (10.0.0.5:2222)');
    expect((await socket(2)).url).toContain('/endpoints/e6/terminal');
  });

  it('offers the host settings when the credential is missing or refused', async () => {
    await ready();
    await click('db-01');
    for (const [i, code] of ['no_credential', 'auth_failed'].entries()) {
      const sock = await socket(i + 1);
      sock.receive(`{"type":"error","code":"${code}","message":"No."}`);
      sock.end(4001, code);
      const pane = screen.getByRole('region', { name: 'Terminal on db-01' });
      expect(await within(pane).findByRole('button', { name: 'Show host settings' })).toBeInTheDocument();
      expect(within(pane).queryByRole('button', { name: 'Show host key' })).toBeNull();
      await fireEvent.click(within(pane).getByRole('button', { name: 'Reconnect' }));
    }
  });
});

describe('a host with only a BMC', () => {
  it('opens a blank tab inside the click, then sends it to the ticket, once for repeated clicks', async () => {
    const { open, tab, server } = await ready();
    const first = click('bmc-01');
    // Before any request has answered.
    expect(open).toHaveBeenCalledWith('about:blank', '_blank');
    expect(tab.opener).toBeNull();
    expect(tab.location.replace).not.toHaveBeenCalled();
    void click('bmc-01');
    await first;
    await waitFor(() => expect(tab.location.replace).toHaveBeenCalledWith(ticketURL));
    await click('bmc-01', { detail: 2 });
    await click('bmc-01');
    await settle();
    expect(open).toHaveBeenCalledTimes(1);
    expect(posts(server)).toEqual([ticketPath('bmc-01')]);
    expect(FakeSocket.all).toHaveLength(0);
    // Later, a click opens it again.
    const now = Date.now();
    vi.spyOn(Date, 'now').mockReturnValue(now + 5000);
    await click('bmc-01');
    await waitFor(() => expect(open).toHaveBeenCalledTimes(2));
  });

  it('keeps the ticket URL out of history and storage', async () => {
    const push = vi.spyOn(history, 'pushState');
    const replace = vi.spyOn(history, 'replaceState');
    const nav = await import('$app/navigation');
    const { tab } = await ready();
    await click('bmc-01');
    await waitFor(() => expect(tab.location.replace).toHaveBeenCalled());
    const kept = JSON.stringify([
      location.href,
      history.state,
      push.mock.calls,
      replace.mock.calls,
      vi.mocked(nav.pushState).mock.calls.map((c) => [String(c[0]), c[1]]),
      vi.mocked(nav.replaceState).mock.calls.map((c) => [String(c[0]), c[1]]),
      { ...localStorage },
      { ...sessionStorage },
    ]);
    expect(kept).not.toContain('SECRET-TICKET');
    expect(document.body.innerHTML).not.toContain('SECRET-TICKET');
  });

  /** Holds back the answers for one host until released. */
  function hold(id: string) {
    let release = () => {};
    const gate = new Promise<void>((r) => (release = r));
    const inner = globalThis.fetch;
    vi.stubGlobal('fetch', async (...args: Parameters<typeof fetch>) => {
      if (String(args[0]).includes(`/hosts/${id}`)) await gate;
      return inner(...args);
    });
    return release;
  }

  it('drops a slow open once another host was opened', async () => {
    const { tab, server } = await ready();
    const release = hold('h2');
    await click('bmc-01');
    await click('db-01');
    await socket(1);
    release();
    await waitFor(() => expect(tab.close).toHaveBeenCalled());
    await settle();
    expect(tab.location.replace).not.toHaveBeenCalled();
    expect(posts(server)).toEqual([]);
  });

  it('keeps a confirmation when an earlier open answers late', async () => {
    await ready();
    const release = hold('h1');
    await click('db-01');
    await click('live-01');
    await screen.findByRole('dialog', { name: 'Open the BMC panel of prod host live-01?' });
    release();
    await settle();
    expect(FakeSocket.all).toHaveLength(0);
    expect(screen.getByRole('dialog', { name: 'Open the BMC panel of prod host live-01?' })).toBeInTheDocument();
  });

  it('ignores an Enter held over from opening, until Enter is pressed in the terminal', async () => {
    await ready();
    await click('db-01');
    await socket(1);
    const screenEl = document.querySelector('section.pane .screen')!;
    expect(await fireEvent.keyDown(screenEl, { key: 'Enter', repeat: true })).toBe(false);
    expect(await fireEvent.keyDown(screenEl, { key: 'Enter' })).toBe(true);
    expect(await fireEvent.keyDown(screenEl, { key: 'Enter', repeat: true })).toBe(true);
  });

  it('asks first on a prod host, opening no tab before the confirmation', async () => {
    const { open, tab, server } = await ready();
    await click('live-01');
    const dialog = await screen.findByRole('dialog', { name: 'Open the BMC panel of prod host live-01?' });
    expect(open).not.toHaveBeenCalled();
    expect(posts(server)).toEqual([]);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Open panel' }));
    await waitFor(() => expect(tab.location.replace).toHaveBeenCalledWith(ticketURL));
    expect(open).toHaveBeenCalledTimes(1);
  });

  it('offers the card itself in the question about a prod host', async () => {
    const { open, server } = await ready();
    await click('live-01');
    const dialog = await screen.findByRole('dialog', { name: 'Open the BMC panel of prod host live-01?' });
    expect(dialog).toHaveTextContent(/without Lumarack/);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Open directly' }));
    await waitFor(() => expect(server.writes().map((c) => c.path).filter((p) => p.endsWith('/bmc-direct'))).toHaveLength(1));
    expect(posts(server)).toEqual([]);
    expect(open).toHaveBeenCalledTimes(1);
  });

  it('asks when the host is prod now though the list said otherwise, and closes the blank tab', async () => {
    const { open, tab, server } = await ready();
    await click('stale-01');
    const dialog = await screen.findByRole('dialog', { name: 'Open the BMC panel of prod host stale-01?' });
    expect(tab.close).toHaveBeenCalled();
    expect(tab.location.replace).not.toHaveBeenCalled();
    expect(posts(server)).toEqual([]);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(open).toHaveBeenCalledTimes(1);
    expect(posts(server)).toEqual([]);
  });

  it('closes the blank tab and says why when the host cannot be read', async () => {
    const { tab, server } = await ready({ more: { [`GET ${ws}/hosts/h2`]: { status: 500, body: { error: 'Something went wrong.' } } } });
    await click('bmc-01');
    await waitFor(() => expect(tab.close).toHaveBeenCalled());
    expect(await within(tabsSection()).findByText('Something went wrong.')).toBeInTheDocument();
    expect(posts(server)).toEqual([]);
  });

  it('closes the tab on a refused ticket and leads to the certificate on a 409', async () => {
    const pin = {
      hostId: 'h2', hostName: 'bmc-01', endpointId: 'e2', kind: 'bmc', driver: 'idrac', address: '10.0.0.2', port: 443,
      state: 'none', pinned: null, pending: null, bmcProfile: null,
    };
    const { tab } = await ready({
      more: {
        [`POST ${ticketPath('bmc-01')}`]: { status: 409, body: { error: 'The BMC certificate changed.' } },
        [`GET ${ws}/hosts/h2/endpoints/e2/tls-pin`]: { status: 200, body: pin },
      },
    });
    await click('bmc-01');
    const dialog = await screen.findByRole('dialog', { name: 'BMC panel of bmc-01' });
    expect(within(dialog).getByRole('alert')).toHaveTextContent('The BMC certificate changed.');
    expect(tab.close).toHaveBeenCalled();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Show certificate' }));
    await waitFor(() => expect(document.activeElement).toBe(document.getElementById('tlspin-e2')));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('offers no certificate for another failure', async () => {
    await ready({ more: { [`POST ${ticketPath('bmc-01')}`]: { status: 502, body: { error: 'Unreachable.' } } } });
    await click('bmc-01');
    const dialog = await screen.findByRole('dialog', { name: 'BMC panel of bmc-01' });
    expect(within(dialog).queryByRole('button', { name: 'Show certificate' })).toBeNull();
  });

  it('on desktop opens in the default browser and says so', async () => {
    const { open, server } = await ready({ desktop: true });
    await click('bmc-01');
    expect(await within(tabsSection()).findByText('The BMC panel of bmc-01 opened in your web browser.')).toBeInTheDocument();
    expect(open).not.toHaveBeenCalled();
    expect(posts(server)).toEqual([ticketPath('bmc-01')]);
    await fireEvent.click(within(tabsSection()).getByRole('button', { name: 'Dismiss' }));
    expect(screen.queryByText(/opened in your web browser/)).toBeNull();
  });
});

describe('what never connects', () => {
  it('says that a host has no SSH or BMC endpoint, and offers to add one', async () => {
    const { open, server } = await ready();
    await click('none-01');
    expect(await within(tabsSection()).findByText('none-01 has no SSH, BMC, VNC or RDP endpoint.')).toBeInTheDocument();
    expect(open).not.toHaveBeenCalled();
    expect(FakeSocket.all).toHaveLength(0);
    expect(server.writes()).toEqual([]);
    await fireEvent.click(within(tabsSection()).getByRole('button', { name: 'Add endpoint' }));
    expect(await screen.findByRole('dialog', { name: /endpoint/i })).toBeInTheDocument();
  });

  it('only selects for a viewer', async () => {
    const { open, server } = await ready({ role: 'viewer' });
    for (const name of ['db-01', 'bmc-01']) {
      await click(name);
      await press(hostRow(name), 'Enter');
      expect(hostRow(name)).toHaveAttribute('aria-selected', 'true');
    }
    await settle();
    expect(open).not.toHaveBeenCalled();
    expect(FakeSocket.all).toHaveLength(0);
    expect(server.writes()).toEqual([]);
    expect(within(detailPane()).queryByRole('button', { name: /Open terminal|Open BMC panel/ })).toBeNull();
    expect(screen.getByText('Select a host in the tree to see its details.')).toBeInTheDocument();
  });

  it('restores the host in the URL, and on back and forward, without opening it', async () => {
    const { open, tab } = stubOpen();
    const { server } = await start({ url: '/?w=w1&host=h2', more: {} });
    await waitFor(() => expect(within(detailPane()).getByRole('heading', { name: 'bmc-01' })).toBeInTheDocument());
    history.replaceState(null, '', '/?w=w1&host=h1');
    window.dispatchEvent(new PopStateEvent('popstate'));
    await waitFor(() => expect(within(detailPane()).getByRole('heading', { name: 'db-01' })).toBeInTheDocument());
    await settle();
    expect(open).not.toHaveBeenCalled();
    expect(tab.location.replace).not.toHaveBeenCalled();
    expect(FakeSocket.all).toHaveLength(0);
    expect(server.writes()).toEqual([]);
  });

  it('does not open a host that is renamed or moved', async () => {
    const renamed = { ...specs[0], name: 'db-02' };
    const { open, server } = await ready({
      more: {
        [`PATCH ${ws}/hosts/h1`]: { status: 200, body: { id: 'h1', folderId: null, name: 'db-02', notes: '' } },
        [`GET ${unfiledPath}`]: [
          { status: 200, body: { hosts: specs.map(listed), next: null } },
          { status: 200, body: { hosts: [renamed, ...specs.slice(1)].map(listed), next: null } },
        ],
      },
    });
    await press(hostRow('db-01'), 'F2');
    const dialog = screen.getByRole('dialog', { name: 'Rename host db-01' });
    await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: 'db-02' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Rename' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    // The tree reloads after the dialog has closed.
    await press(await screen.findByRole('treeitem', { name: /^db-02/ }), 'M', { ctrlKey: true, shiftKey: true });
    expect(screen.getByRole('dialog', { name: 'Move host db-02' })).toBeInTheDocument();
    await settle();
    expect(open).not.toHaveBeenCalled();
    expect(FakeSocket.all).toHaveLength(0);
    expect(server.writes().map((c) => c.method)).toEqual(['PATCH']);
  });

  it('does not open a host whose menu is opened', async () => {
    const { open, server } = await ready();
    await fireEvent.click(rowButton('db-01', 'Actions for db-01'));
    expect(itemNames(menu('Actions for db-01'))).toContain('Open terminal');
    await settle();
    expect(FakeSocket.all).toHaveLength(0);
    expect(open).not.toHaveBeenCalled();
    expect(reads(server, 'h1')).toBe(0);
    expect(hostRow('db-01')).toHaveAttribute('aria-selected', 'false');
  });
});

describe('leaving the Hosts page', () => {
  it('keeps open terminals connected, leaves the address and the keyboard alone, and comes back', async () => {
    const { rerender } = await ready();
    await click('db-01');
    const s = await socket(1);
    await rerender({ active: false });
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(s.readyState).not.toBe(FakeSocket.CLOSED);
    await rerender({ active: true });
    await settle();
    expect(FakeSocket.all).toHaveLength(1);
    expect(s.readyState).not.toBe(FakeSocket.CLOSED);
  });
});
