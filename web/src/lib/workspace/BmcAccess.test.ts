// Open directly, and what is said about a failed automatic login (R0.19).
import { fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import type { Endpoint } from './api';
import BmcAccess from './BmcAccess.svelte';
import { openDirect } from './panel';

const ep = '/api/workspaces/w1/hosts/h1/endpoints/e1';
const workspace = { id: 'w1', name: 'Client A', role: 'operator' as const, runFleet: false };
const endpoint = (experimentalLogin: boolean) => ({ id: 'e1', kind: 'bmc', address: '192.0.2.10', port: 443, driver: 'idrac', experimentalLogin }) as Endpoint;

function show(login: Reply | null, auto = true) {
  const server = fakeServer(login ? { [`GET ${ep}/bmc-login`]: login } : {});
  const onOpenPanel = vi.fn();
  const onOpenDirect = vi.fn();
  render(BmcAccess, {
    context: apiContext(new Api(() => {})),
    props: { workspace, hostId: 'h1', hostName: 'db-01', endpoint: endpoint(auto), onOpenPanel, onOpenDirect },
  });
  return { server, onOpenPanel, onOpenDirect };
}
const state = (reason: string, over: object = {}): Reply => ({ status: 200, body: { known: true, reason, at: '2026-12-27T10:00:00Z', until: null, ...over } });

afterEach(() => vi.unstubAllGlobals());

describe('BmcAccess', () => {
  it('says why the last login failed and when it is tried again, with Try again', async () => {
    const until = new Date(Date.now() + 60_000).toISOString();
    const { onOpenPanel } = show(state('session_limit', { until }));
    expect(await screen.findByText(/no free session/)).toHaveTextContent(/It tries again after/);
    await fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(onOpenPanel).toHaveBeenCalledOnce();
  });

  it('says of an iLO that nobody tried a real one, and nothing of the others', () => {
    const props = { workspace, hostId: 'h1', hostName: 'db-01', onOpenPanel: vi.fn(), onOpenDirect: vi.fn() };
    fakeServer({});
    const { unmount } = render(BmcAccess, { context: apiContext(new Api(() => {})), props: { ...props, endpoint: { ...endpoint(false), driver: 'ilo' } as Endpoint } });
    expect(screen.getByText(/Not tried on a real iLO yet/)).toHaveTextContent('then use “Open directly”');
    unmount();
    show(null, false);
    expect(screen.queryByText(/Not tried on a real/)).toBeNull();
  });

  it('never shows a code it does not know', async () => {
    show(state('constructor'));
    expect(await screen.findByText(/The login failed\./)).not.toHaveTextContent('constructor');
  });

  it('is quiet after a login that worked, and asks nothing for a login by hand', async () => {
    const { server } = show(state(''));
    const asked = (s: typeof server) => s.calls.filter((c) => c.path === `${ep}/bmc-login`);
    await vi.waitFor(() => expect(asked(server)).toHaveLength(1));
    expect(screen.queryByRole('status')).toBeNull();
    const second = show(null, false);
    expect(asked(second.server)).toHaveLength(0);
  });

  const patch = (reply: Reply, role: 'admin' | 'operator' = 'admin') => {
    const server = fakeServer({ [`PATCH ${ep}`]: reply });
    const onChanged = vi.fn();
    render(BmcAccess, {
      context: apiContext(new Api(() => {})),
      props: { workspace: { ...workspace, role }, hostId: 'h1', hostName: 'db-01', endpoint: endpoint(false), onOpenPanel: vi.fn(), onOpenDirect: vi.fn(), onChanged },
    });
    return { server, onChanged };
  };

  it('says that the login by itself is off, and turns only that on', async () => {
    const { server, onChanged } = patch({ status: 200, body: { id: 'e1', hostId: 'h1', kind: 'bmc', address: '192.0.2.10', port: 443, driver: 'idrac', experimentalLogin: true } });
    await fireEvent.click(screen.getByRole('button', { name: 'Log in by itself' }));
    await vi.waitFor(() => expect(onChanged).toHaveBeenCalledWith(expect.objectContaining({ id: 'e1', experimentalLogin: true })));
    expect(server.bodyOf('PATCH', ep)).toEqual({ experimentalLogin: true });
  });

  it('says why it could not be turned on', async () => {
    const { onChanged } = patch({ status: 403, body: { error: 'Only an admin can change this.' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Log in by itself' }));
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(onChanged).not.toHaveBeenCalled();
  });

  it('sends an operator to an admin', () => {
    patch({ status: 200 }, 'operator');
    expect(screen.queryByRole('button', { name: 'Log in by itself' })).toBeNull();
    expect(screen.getByText(/An admin can let Lumarack log in/)).toBeInTheDocument();
  });

  it('offers Open directly and says that Lumarack is not in between', async () => {
    const { onOpenDirect } = show(null, false);
    expect(screen.getByText(/without Lumarack\. You log in there yourself/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Open the BMC of db-01 directly' }));
    expect(onOpenDirect).toHaveBeenCalledOnce();
  });
});

describe('openDirect', () => {
  const tab = () => {
    const w = { opener: {}, close: vi.fn(), location: { replace: vi.fn() } };
    vi.stubGlobal('open', vi.fn(() => w));
    return w;
  };

  it('sends a tab without a link to the app to the address', async () => {
    const w = tab();
    fakeServer({ [`POST ${ep}/bmc-direct`]: { status: 200, body: { url: 'https://192.0.2.10/' } } });
    expect(await openDirect(new Api(() => {}), 'w1', 'h1', 'e1')).toEqual({ ok: true });
    expect(w.opener).toBeNull();
    expect(w.location.replace).toHaveBeenCalledWith('https://192.0.2.10/');
  });

  it.each(['http://192.0.2.10/', 'javascript:alert(1)', 'https://u@192.0.2.10/', 'https://192.0.2.10/x'])('does not follow %s', async (url) => {
    const w = tab();
    fakeServer({ [`POST ${ep}/bmc-direct`]: { status: 200, body: { url } } });
    expect((await openDirect(new Api(() => {}), 'w1', 'h1', 'e1')).ok).toBe(false);
    expect(w.close).toHaveBeenCalled();
    expect(w.location.replace).not.toHaveBeenCalled();
  });

  it('opens no tab on desktop', async () => {
    tab();
    fakeServer({ [`POST ${ep}/bmc-direct`]: { status: 200, body: { opened: true } } });
    expect(await openDirect(new Api(() => {}), 'w1', 'h1', 'e1', true)).toEqual({ ok: true });
    expect(window.open).not.toHaveBeenCalled();
  });
});
