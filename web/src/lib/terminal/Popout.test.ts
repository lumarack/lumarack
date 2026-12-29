import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import { FakeSocket, stubSockets } from './fake-socket.test-util';
import Popout from './Popout.svelte';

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
    cols: 100,
    rows: 30,
  }),
}));

const w = 'abcdefgh01234567';
const ticket = 'P'.repeat(43);
const desc = { workspace: 'w1', hostId: 'h1', hostName: 'db-01', environment: 'prod', endpointId: 'e1', endpoint: '10.0.0.5:22' };
const fakeWindow = () => ({ closed: false, postMessage: vi.fn() });

function message(data: unknown, origin: string, source: unknown) {
  const e = new MessageEvent('message', { data, origin });
  Object.defineProperty(e, 'source', { value: source });
  window.dispatchEvent(e);
}

const unset = { value: null, source: 'default' };
/** The host's settings as the server resolves them now. */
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

let server: ReturnType<typeof fakeServer>;

async function start(
  opener: unknown,
  search = `?w=${w}`,
  { user = 'u2', hostSettings = settings('prod'), desktop = false, routes = {} as Record<string, Reply | Reply[]> } = {},
) {
  history.replaceState(null, '', `/popout${search}`);
  vi.stubGlobal('opener', opener);
  server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    'GET /api/workspaces/w1/hosts/h1/settings': hostSettings,
    ...routes,
  });
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api)]);
  for (const [k, v] of shellContext({ logout: () => {}, instanceAdmin: () => false, userId: () => user, desktop: () => desktop }))
    context.set(k, v);
  return render(Popout, { context });
}

const remember = (panes: unknown[], user = 'u2') => sessionStorage.setItem(`lumarack.popout.${w}`, JSON.stringify({ user, panes }));

beforeEach(() => {
  stubSockets();
  sessionStorage.clear();
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      disconnect() {}
    },
  );
});
afterEach(() => vi.unstubAllGlobals());

describe('pop-out window (T9.2b)', () => {
  it('attaches what its opener sends, moves it back, and keeps one socket at a time', async () => {
    const opener = fakeWindow();
    await start(opener);
    expect(opener.postMessage).toHaveBeenCalledWith({ type: 'lumarack.hello', window: w }, location.origin);
    expect(screen.getByRole('status')).toHaveTextContent('Waiting for the main window');

    const panes = { type: 'lumarack.panes', window: w, panes: [{ ...desc, ticket }] };
    // Another origin, another source, another window ID, a malformed pane: all ignored.
    message(panes, 'https://bmc.example', opener);
    message(panes, location.origin, fakeWindow());
    message({ ...panes, window: 'zzzzzzzzzzzzzzzz' }, location.origin, opener);
    message({ ...panes, panes: [{ ...desc, environment: 'dev', ticket }] }, location.origin, opener);
    await new Promise((r) => setTimeout(r, 20));
    expect(FakeSocket.all).toHaveLength(0);

    message(panes, location.origin, opener);
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    const sock = FakeSocket.all[0];
    expect(sock.url).toBe('ws://localhost:3000/api/workspaces/w1/hosts/h1/endpoints/e1/terminal/attach');
    expect(sock.protocols).toContain(`lumarack.reattach.${ticket}`);
    // The pane shows its host and environment like any other.
    const region = screen.getByRole('region', { name: 'Terminal on db-01' });
    expect(within(region).getByText('prod')).toBeInTheDocument();

    sock.receive('{"type":"connected"}');
    // A changed size first, so full-screen programs redraw; then the bar's switch.
    expect(sock.controls()).toEqual([
      { type: 'resize', cols: 100, rows: 29 },
      { type: 'resize', cols: 100, rows: 30 },
      { type: 'stats', on: true },
    ]);
    // The descriptors are kept for a reload of this window: never the ticket.
    const kept = sessionStorage.getItem(`lumarack.popout.${w}`);
    expect(JSON.parse(kept!)).toEqual({ user: 'u2', panes: [desc] });
    expect(kept).not.toContain(ticket);

    await fireEvent.click(await screen.findByRole('button', { name: 'Move back: db-01' }));
    expect(sock.controls().at(-1)).toEqual({ type: 'detach' });
    const back = 'B'.repeat(43);
    sock.receive(JSON.stringify({ type: 'detached', ticket: back }));
    await waitFor(() => expect(opener.postMessage).toHaveBeenCalledTimes(2));
    expect(opener.postMessage).toHaveBeenLastCalledWith({ type: 'lumarack.return', window: w, panes: [{ ...desc, ticket: back }] }, location.origin);

    sock.end(4002, 'moved');
    expect(await screen.findByText('This window holds no terminals.')).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('moves everything back and closes itself on Close window', async () => {
    const close = vi.spyOn(window, 'close').mockImplementation(() => {});
    const opener = fakeWindow();
    await start(opener);
    message({ type: 'lumarack.panes', window: w, panes: [{ ...desc, ticket }] }, location.origin, opener);
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    const sock = FakeSocket.all[0];
    sock.receive('{"type":"connected"}');
    await fireEvent.click(await screen.findByRole('button', { name: 'Close window' }));
    sock.receive(JSON.stringify({ type: 'detached', ticket: 'C'.repeat(43) }));
    await waitFor(() => expect(opener.postMessage).toHaveBeenCalledTimes(2));
    expect(close).not.toHaveBeenCalled();
    sock.end(4002, 'moved');
    await waitFor(() => expect(close).toHaveBeenCalled());
  });

  it('attaches its terminal again when the main window never takes it back', async () => {
    const opener = fakeWindow();
    await start(opener);
    message({ type: 'lumarack.panes', window: w, panes: [{ ...desc, ticket }] }, location.origin, opener);
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    const sock = FakeSocket.all[0];
    sock.receive('{"type":"connected"}');
    vi.useFakeTimers({ toFake: ['setTimeout', 'Date'] });
    try {
      await fireEvent.click(await screen.findByRole('button', { name: 'Move back: db-01' }));
      const back = 'D'.repeat(43);
      sock.receive(JSON.stringify({ type: 'detached', ticket: back }));
      await vi.advanceTimersByTimeAsync(0);
      expect(opener.postMessage).toHaveBeenCalledTimes(2);
      // The old socket is never closed as moved: before the ticket expires, it comes back here.
      await vi.advanceTimersByTimeAsync(24_000);
      expect(FakeSocket.all).toHaveLength(1);
      await vi.advanceTimersByTimeAsync(1_500);
    } finally {
      vi.useRealTimers();
    }
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(FakeSocket.all[1].protocols).toContain(`lumarack.reattach.${'D'.repeat(43)}`);
  });

  it('without an opener shows nothing moved and opens no socket', async () => {
    await start(null);
    expect(await screen.findByText(/the main window did not answer/)).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(0);
  });

  it('after a reload shows its panes disconnected, and connects only on Connect', async () => {
    // Stored as lab; the host is prod now, and the pane says so.
    remember([{ ...desc, environment: 'lab' }]);
    const opener = fakeWindow();
    await start(opener);
    // Nobody is asked for tickets: the old ones went with the old page.
    expect(opener.postMessage).not.toHaveBeenCalled();
    const region = await screen.findByRole('region', { name: 'Terminal on db-01' });
    expect(within(region).getByText('Not connected')).toBeInTheDocument();
    expect(await within(region).findByText('prod')).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 20));
    expect(FakeSocket.all).toHaveLength(0);
    await fireEvent.click(within(region).getByRole('button', { name: 'Connect' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    expect(FakeSocket.all[0].url).toContain('/hosts/h1/endpoints/e1/terminal?cols=100&rows=30');
  });

  it('drops a remembered pane whose host is gone or no longer permitted', async () => {
    remember([desc]);
    await start(null, `?w=${w}`, { hostSettings: { status: 404, body: { error: 'No such host.' } } });
    expect(await screen.findByText(/gone or no longer yours/)).toBeInTheDocument();
    expect(screen.queryByRole('region')).toBeNull();
  });

  it("never shows another user's remembered panes, and forgets its own when the session ends", async () => {
    remember([desc], 'u1');
    await start(null);
    expect(await screen.findByText(/the main window did not answer/)).toBeInTheDocument();
    expect(screen.queryByRole('region')).toBeNull();

    remember([desc]);
    const r = await start(null);
    await screen.findAllByRole('region', { name: 'Terminal on db-01' });
    // Log out or expiry unmounts the page without unloading it.
    r.unmount();
    expect(sessionStorage.getItem(`lumarack.popout.${w}`)).toBeNull();
  });

  it('ignores a remembered pane that is malformed', async () => {
    remember([{ ...desc, hostId: '../x' }]);
    await start(null);
    expect(await screen.findByText(/the main window did not answer/)).toBeInTheDocument();
    expect(screen.queryByRole('region')).toBeNull();
  });

  it('refuses a window ID of the wrong shape', async () => {
    const opener = fakeWindow();
    await start(opener, '?w=../../x');
    expect(await screen.findByText(/not opened from Lumarack/)).toBeInTheDocument();
    expect(opener.postMessage).not.toHaveBeenCalled();
  });
});

describe('desktop pop-out window (T9.2c)', () => {
  const take = `DELETE /api/desktop/windows/${w}/handoff`;
  const desktopRoutes = (handoff: Reply[]): Record<string, Reply | Reply[]> => ({
    [take]: handoff,
    'POST /api/desktop/socket-ticket': { status: 200, body: { ticket: 'S'.repeat(43) } },
    'POST /api/desktop/windows/main/handoff': { status: 204 },
    [`DELETE /api/desktop/windows/${w}`]: { status: 204 },
  });
  const none: Reply = { status: 404, body: { error: 'Nothing is moving to this window.' } };

  it('takes its handoff once, moves the terminal back through the main window\'s, and never uses window.open or postMessage', async () => {
    const open = vi.fn();
    vi.stubGlobal('open', open);
    await start(null, `?w=${w}`, { desktop: true, routes: desktopRoutes([none, { status: 200, body: { panes: [{ ...desc, ticket }] } }, none]) });
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1), { timeout: 3000 });
    const sock = FakeSocket.all[0];
    expect(sock.url).toMatch(/\/hosts\/h1\/endpoints\/e1\/terminal\/attach$/);
    // The reattach ticket and the loopback's socket ticket (T8.D2).
    expect(sock.protocols).toContain(`lumarack.reattach.${ticket}`);
    expect(sock.protocols).toContain(`lumarack.desktop.${'S'.repeat(43)}`);
    expect(server.calls.filter((c) => c.method === 'DELETE' && c.path.endsWith('/handoff'))).toHaveLength(2);
    sock.receive('{"type":"connected"}');

    await fireEvent.click(await screen.findByRole('button', { name: 'Move back: db-01' }));
    const back = 'B'.repeat(43);
    sock.receive(JSON.stringify({ type: 'detached', ticket: back }));
    await waitFor(() => expect(server.bodyOf('POST', '/api/desktop/windows/main/handoff')).toEqual({ panes: [{ ...desc, ticket: back }] }));
    sock.end(4002, 'moved');
    expect(await screen.findByText('This window holds no terminals.')).toBeInTheDocument();
    expect(open).not.toHaveBeenCalled();
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('closes itself through the window route after moving everything back', async () => {
    const close = vi.spyOn(window, 'close').mockImplementation(() => {});
    await start(null, `?w=${w}`, { desktop: true, routes: desktopRoutes([{ status: 200, body: { panes: [{ ...desc, ticket }] } }, none]) });
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    const sock = FakeSocket.all[0];
    sock.receive('{"type":"connected"}');
    await fireEvent.click(await screen.findByRole('button', { name: 'Close window' }));
    sock.receive(JSON.stringify({ type: 'detached', ticket: 'C'.repeat(43) }));
    await waitFor(() => expect(server.bodyOf('POST', '/api/desktop/windows/main/handoff')).toBeTruthy());
    expect(server.calls.some((c) => c.method === 'DELETE' && c.path === `/api/desktop/windows/${w}`)).toBe(false);
    sock.end(4002, 'moved');
    await waitFor(() => expect(server.calls.some((c) => c.method === 'DELETE' && c.path === `/api/desktop/windows/${w}`)).toBe(true));
    expect(close).not.toHaveBeenCalled();
  });

  it('keeps the terminal when the main window cannot take it', async () => {
    const routes = desktopRoutes([{ status: 200, body: { panes: [{ ...desc, ticket }] } }, none]);
    routes['POST /api/desktop/windows/main/handoff'] = { status: 429, body: { error: 'Too many terminals are moving.' } };
    await start(null, `?w=${w}`, { desktop: true, routes });
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    const sock = FakeSocket.all[0];
    sock.receive('{"type":"connected"}');
    await fireEvent.click(await screen.findByRole('button', { name: 'Move back: db-01' }));
    sock.receive(JSON.stringify({ type: 'detached', ticket: 'E'.repeat(43) }));
    expect(await screen.findByText('The terminals could not move back. Try again.')).toBeInTheDocument();
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(FakeSocket.all[1].protocols).toContain(`lumarack.reattach.${'E'.repeat(43)}`);
  });

  it('drops a malformed handoff whole and opens no socket', async () => {
    await start(null, `?w=${w}`, { desktop: true, routes: desktopRoutes([{ status: 200, body: { panes: [{ ...desc, ticket }, { ...desc, ticket: 'x' }] } }]) });
    expect(await screen.findByText(/the main window did not answer/)).toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(0);
  });

  it('closes an empty window through the window route', async () => {
    const close = vi.spyOn(window, 'close').mockImplementation(() => {});
    await start(null, `?w=${w}`, { desktop: true, routes: desktopRoutes([{ status: 200, body: { panes: [] } }]) });
    expect(await screen.findByText(/the main window did not answer/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Close window' }));
    await waitFor(() => expect(server.calls.some((c) => c.method === 'DELETE' && c.path === `/api/desktop/windows/${w}`)).toBe(true));
    expect(close).not.toHaveBeenCalled();
  });
});

describe('pop-out restored from a layout (T9.2d)', () => {
  const detail: Reply = {
    status: 200,
    body: {
      host: { id: 'h1', folderId: null, name: 'db-01', notes: '', tags: { own: [], inherited: { value: [], source: 'default' } } },
      endpoints: [{ id: 'e1', hostId: 'h1', kind: 'ssh', address: '10.0.0.5', port: 22, driver: '' }],
    },
  };
  const tabs = [
    {
      root: {
        dir: 'column',
        ratio: 0.5,
        a: { pane: { host: 'h1', endpoint: 'e1', kind: 'terminal' } },
        b: { pane: { host: 'h1', endpoint: 'e1', kind: 'sftp' } },
      },
    },
  ];

  it('opens the tabs its opener gives it disconnected, takes nothing else, and answers with IDs only', async () => {
    const opener = fakeWindow();
    const ch = new BroadcastChannel('lumarack-windows');
    const got: Record<string, unknown>[] = [];
    ch.onmessage = (e) => got.push(e.data);
    await start(opener, `?w=${w}`, { routes: { 'GET /api/workspaces/w1/hosts/h1': detail } });
    const restore = { type: 'lumarack.restore', window: w, workspace: 'w1', tabs };

    // On the web, the channel, another window, another origin, another window ID and a ticket are all ignored.
    ch.postMessage({ type: 'restore', window: w, workspace: 'w1', tabs });
    message(restore, location.origin, fakeWindow());
    message(restore, 'https://bmc.example', opener);
    message({ ...restore, window: 'zzzzzzzzzzzzzzzz' }, location.origin, opener);
    message({ ...restore, tabs: [{ root: { pane: { ...tabs[0].root.a.pane, ticket } } }] }, location.origin, opener);
    await new Promise((r) => setTimeout(r, 30));
    expect(screen.getByRole('status')).toHaveTextContent('Waiting for the main window');
    expect(got).not.toContainEqual(expect.objectContaining({ type: 'restore-ask' }));

    message(restore, location.origin, opener);
    expect(await screen.findAllByText('Restored from a saved layout. Nothing is connected until you connect.')).toHaveLength(2);
    expect(within(screen.getByRole('region', { name: 'Terminal on db-01' })).getByText('prod')).toBeInTheDocument();
    // The opener's answer no longer counts: nothing attaches.
    message({ type: 'lumarack.panes', window: w, panes: [{ ...desc, ticket }] }, location.origin, opener);
    await new Promise((r) => setTimeout(r, 30));
    expect(FakeSocket.all).toHaveLength(0);
    expect(server.calls.filter((c) => c.method !== 'GET')).toEqual([]);

    got.length = 0;
    ch.postMessage({ type: 'layout-query', workspace: 'w1' });
    await waitFor(() => expect(got.find((m) => m.type === 'layout')).toEqual({ type: 'layout', window: w, tabs }));
    ch.postMessage({ type: 'layout-query', workspace: 'w2' });
    await new Promise((r) => setTimeout(r, 30));
    expect(got.filter((m) => m.type === 'layout')).toHaveLength(1);
    ch.close();
  });

  it('on the desktop, asks on the channel and takes its own window ID only', async () => {
    const ch = new BroadcastChannel('lumarack-windows');
    const got: Record<string, unknown>[] = [];
    ch.onmessage = (e) => got.push(e.data);
    await start(null, `?w=${w}`, {
      desktop: true,
      routes: {
        'GET /api/workspaces/w1/hosts/h1': detail,
        [`DELETE /api/desktop/windows/${w}/handoff`]: { status: 404, body: { error: 'none' } },
      },
    });
    await waitFor(() => expect(got).toContainEqual({ type: 'restore-ask', window: w }));
    ch.postMessage({ type: 'restore', window: 'zzzzzzzzzzzzzzzz', workspace: 'w1', tabs });
    await new Promise((r) => setTimeout(r, 30));
    expect(screen.getByRole('status')).toHaveTextContent('Waiting for the main window');
    ch.postMessage({ type: 'restore', window: w, workspace: 'w1', tabs });
    expect(await screen.findAllByText('Restored from a saved layout. Nothing is connected until you connect.')).toHaveLength(2);
    expect(FakeSocket.all).toHaveLength(0);
    ch.close();
  });
});
