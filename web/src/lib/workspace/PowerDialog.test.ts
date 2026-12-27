// Power actions in the detail panel's Redfish section (T5.2c, T50).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { chooseItem, itemNames, openMenu } from '../menu.test-util';
import RedfishStatus from './RedfishStatus.svelte';

const ws = '/api/workspaces/w1';
const epPath = `GET ${ws}/hosts/h1/endpoints/e1/redfish`;
const postPath = `POST ${ws}/hosts/h1/endpoints/e1/redfish/power`;
const all = ['On', 'GracefulShutdown', 'ForceOff', 'GracefulRestart'];
const workspace = { id: 'w1', name: 'Client A', role: 'operator' as const, runFleet: false };

/** An endpoint status whose one System offers the given types; undefined leaves the field out, as for a viewer. */
const withTypes = (types: string[] | undefined, over: Record<string, unknown> = {}, power = 'Off') => ({
  host_id: 'h1',
  endpoint_id: 'e1',
  state: 'ok',
  collected_at: new Date(Date.now() - 3 * 60_000).toISOString(),
  stale: false,
  snapshot: {
    systems: [
      {
        id: 'System.Embedded.1',
        power_state: power,
        health: 'OK',
        health_rollup: 'OK',
        conditions: [],
        ...(types ? { allowed_reset_types: types } : {}),
      },
    ],
    chassis: [],
    dropped: 0,
    skipped: 0,
  },
  ...over,
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

async function show(routes: Record<string, Reply | Reply[]>, environment: 'prod' | 'lab' | null = 'lab') {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: operator }, ...routes });
  const api = new Api(() => {});
  await api.session();
  const refreshList = vi.fn();
  const view = render(RedfishStatus, {
    context: apiContext(api),
    props: { workspace, hostId: 'h1', endpointId: 'e1', hostName: 'db-01', environment, address: '10.0.0.5:443', refreshList },
  });
  return { server, refreshList, view };
}

const gets = (server: ReturnType<typeof fakeServer>) =>
  server.calls.filter((c) => c.method === 'GET' && c.path.endsWith('/redfish')).length;

/** Picks an action from the Power menu. */
async function choose(label: string) {
  await screen.findByRole('button', { name: 'Power' });
  await chooseItem('Power', `${label}…`);
}

/** Opens the action's dialog and presses its confirm button. */
async function confirm(label: string) {
  await choose(label);
  await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: label }));
}

describe('power buttons', () => {
  it('shows none to a viewer, whose snapshot has no allowed types', async () => {
    await show({ [epPath]: { status: 200, body: withTypes(undefined) } });
    await screen.findByText('Power: Off');
    expect(screen.queryByRole('group', { name: /Power actions/ })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Power' })).toBeNull();
    expect(screen.queryByText(/Power actions are off/)).toBeNull();
  });

  it('shows only the listed types', async () => {
    await show({ [epPath]: { status: 200, body: withTypes(['GracefulRestart', 'PowerCycle', 'On']) } });
    await screen.findByRole('group', { name: 'Power actions for System System.Embedded.1' });
    expect(itemNames(await openMenu('Power'))).toEqual(['Power on…', 'Restart…']);
  });

  it('puts Force off last and in red, and offers no Power on while the server is on', async () => {
    await show({ [epPath]: { status: 200, body: withTypes(all, {}, 'On') } });
    await screen.findByText('Power: On');
    const menu = await openMenu('Power');
    expect(itemNames(menu)).toEqual(['Restart…', 'Shut down…', 'Force off…']);
    const items = within(menu).getAllByRole('menuitem');
    expect(items.map((i) => /danger/.test(i.className))).toEqual([false, false, true]);
  });

  it.each([
    ['operator', false],
    ['admin', true],
  ] as const)('says that they are off, and shows the way to an %s', async (role, link) => {
    const onHostSettings = vi.fn();
    const server = fakeServer({ [epPath]: { status: 200, body: withTypes(undefined, { actions_off: true }) } });
    render(RedfishStatus, {
      context: apiContext(new Api(() => {})),
      props: { workspace: { ...workspace, role }, hostId: 'h1', endpointId: 'e1', hostName: 'db-01', onHostSettings },
    });
    expect(await screen.findByText(/Power actions are off/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Power' })).toBeNull();
    expect(screen.queryByText(/virtual media/i)).toBeNull();
    const way = screen.queryByRole('link', { name: 'the whole workspace' });
    if (!link) {
      expect(way).toBeNull();
      expect(screen.getByText(/A workspace admin can turn them on/)).toBeInTheDocument();
    } else {
      expect(way).toHaveAttribute('href', expect.stringMatching(/w=w1#bmc$/));
      await fireEvent.click(screen.getByRole('button', { name: 'this host' }));
      expect(onHostSettings).toHaveBeenCalledOnce();
    }
    expect(server.writes()).toEqual([]);
  });
});

describe('PowerDialog', () => {
  it('names the host, environment, endpoint, System and the cached state with its age', async () => {
    await show({ [epPath]: { status: 200, body: withTypes(all, { stale: true }) } });
    await choose('Shut down');
    const d = within(screen.getByRole('dialog', { name: 'Shut down db-01?' }));
    expect(d.getByText('db-01')).toBeInTheDocument();
    expect(d.getByText('lab')).toHaveClass('lr-env--lab');
    expect(d.getByText('10.0.0.5:443')).toBeInTheDocument();
    expect(d.getByText('System.Embedded.1')).toBeInTheDocument();
    expect(d.getByText(/Last reported Off, 3 min ago/)).toBeInTheDocument();
    expect(d.getByText('Stale')).toBeInTheDocument();
    expect(d.getByText(/already reports this server as Off/)).toBeInTheDocument();
    expect(d.queryByLabelText('Type the host name to confirm')).toBeNull();
    expect(d.getByRole('button', { name: 'Shut down' })).toBeEnabled();
  });

  it.each([
    ['Force off', 'lab', true],
    ['Restart', 'prod', true],
    ['Shut down', 'prod', true],
    ['Power on', 'prod', false],
    ['Restart', 'lab', false],
    ['Shut down', 'lab', false],
  ] as const)('%s on %s needs the typed name: %s', async (label, env, typed) => {
    await show({ [epPath]: { status: 200, body: withTypes(all) } }, env);
    await choose(label);
    const d = within(screen.getByRole('dialog'));
    const button = d.getByRole('button', { name: label });
    if (!typed) {
      expect(d.queryByLabelText('Type the host name to confirm')).toBeNull();
      expect(button).toBeEnabled();
      return;
    }
    expect(button).toBeDisabled();
    const input = d.getByLabelText('Type the host name to confirm');
    expect(input).toHaveFocus();
    for (const wrong of ['DB-01', 'db-0', 'db-01 ']) {
      await fireEvent.input(input, { target: { value: wrong } });
      expect(button).toBeDisabled();
    }
    await fireEvent.input(input, { target: { value: 'db-01' } });
    expect(button).toBeEnabled();
  });

  it('sends nothing when Enter is pressed with a wrong or empty name', async () => {
    const { server } = await show({ [epPath]: { status: 200, body: withTypes(all) } }, 'prod');
    await choose('Force off');
    const input = within(screen.getByRole('dialog')).getByLabelText('Type the host name to confirm');
    await fireEvent.submit(input.closest('form')!);
    await fireEvent.input(input, { target: { value: 'DB-01' } });
    await fireEvent.submit(input.closest('form')!);
    expect(server.writes()).toHaveLength(0);
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });

  it('sends one POST with the CSRF token, closes on 202 and waits for the BMC without changing state', async () => {
    let release!: (r: Response) => void;
    const { server } = await show({ [epPath]: { status: 200, body: withTypes(all) } });
    const fetchFn = vi.mocked(fetch);
    const answer = fetchFn.getMockImplementation()!;
    fetchFn.mockImplementation(async (path, init) => {
      if (init?.method !== 'POST') return answer(path as string, init);
      server.calls.push({ method: 'POST', path: String(path), init });
      return new Promise<Response>((r) => (release = r));
    });
    await choose('Shut down');
    const button = within(screen.getByRole('dialog')).getByRole('button', { name: 'Shut down' });
    await fireEvent.click(button);
    await fireEvent.click(button);
    expect(button).toBeDisabled();
    expect(server.writes()).toHaveLength(1);
    const w = server.writes()[0];
    expect(`POST ${w.path}`).toBe(postPath);
    expect(JSON.parse(String(w.init.body))).toEqual({ system: 'System.Embedded.1', reset_type: 'GracefulShutdown' });
    expect(new Headers(w.init.headers).get('X-CSRF-Token')).toBe('csrf-operator');

    release(new Response(JSON.stringify({ status: 'accepted' }), { status: 202, headers: { 'Content-Type': 'application/json' } }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    // The time is in the browser's locale ("14:02" or "02:02 PM"); a minute may pass meanwhile.
    expect(screen.getByRole('status')).toHaveTextContent(/^Shut down sent at \d\d:\d\d(\s[AP]M)?\. Waiting for the BMC to report…$/);
    // No optimistic state: the cache still says On.
    expect(screen.getByText('Power: Off')).toBeInTheDocument();
  });

  it.each([
    [409, 'busy', 'Another power action is running on this BMC. Wait for it to finish.'],
    [503, 'sealed', 'The vault is sealed. An admin must unseal it first.'],
    [503, 'closing', 'The server is shutting down. Try again once it is back.'],
    [409, 'pin_unconfirmed', 'certificate is not confirmed'],
    [409, 'no_profile', 'no BMC credential profile'],
    [502, 'auth_failed', "The BMC refused the stored credential. An admin must fix the host's BMC profile."],
    [502, 'refused', 'The BMC refused the reset.'],
    [502, 'unreachable', 'The BMC could not be reached.'],
    [403, '', 'You do not have permission to run power actions in this workspace.'],
    [404, '', 'This endpoint no longer exists. Reload the host.'],
  ])('shows %s %s in our words and keeps the dialog open', async (status, code, text) => {
    await show({
      [epPath]: { status: 200, body: withTypes(all) },
      [postPath]: { status, body: { error: 'BMC said <img src=x>', ...(code ? { code } : {}) } },
    });
    await confirm('Power on');
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(text);
    expect(alert.textContent).not.toContain('BMC said');
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByRole('button', { name: 'Power on' })).toBeEnabled();
    expect(screen.queryByText(/sent at/)).toBeNull();
  });

  it('shows the rate-limit wait', async () => {
    await show({
      [epPath]: { status: 200, body: withTypes(all) },
      [postPath]: { status: 429, body: { error: 'x', code: 'rate_limited' }, headers: { 'Retry-After': '8' } },
    });
    await confirm('Restart');
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Too many power actions. Wait a few seconds and try again. You can try again in 8 seconds.',
    );
  });

  it('reads the endpoint again when the BMC no longer offers the action', async () => {
    const { server } = await show({
      [epPath]: [{ status: 200, body: withTypes(all) }, { status: 200, body: withTypes(['On']) }],
      [postPath]: { status: 409, body: { error: 'x', code: 'not_allowed' } },
    });
    await confirm('Restart');
    expect(await screen.findByRole('alert')).toHaveTextContent('The BMC no longer offers this action for this system.');
    await waitFor(() => expect(gets(server)).toBe(2));
  });
});

describe('power follow-up', () => {
  it('reads again at 20 s and 65 s, then says the state will show at the next poll', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const { server, refreshList } = await show({
      [epPath]: { status: 200, body: withTypes(all) },
      [postPath]: { status: 202, body: { status: 'accepted' } },
    });
    await confirm('Restart');
    await screen.findByText(/Restart sent at/);
    const start = gets(server);
    await vi.advanceTimersByTimeAsync(20_000);
    expect(gets(server)).toBe(start + 1);
    await vi.advanceTimersByTimeAsync(45_000);
    // The 30 s refreshes and the follow-up at 65 s.
    expect(gets(server)).toBe(start + 4);
    expect(refreshList).toHaveBeenCalledTimes(1);
    expect(screen.getByRole('status')).toHaveTextContent('Waiting for the BMC to report…');
    await vi.advanceTimersByTimeAsync(5_000);
    expect(screen.getByRole('status')).toHaveTextContent('The BMC has not reported a new state yet. It will show at the next poll.');
  });

  it('clears the note once the cache holds a poll from after the action', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const later = new Date(Date.now() + 15_000).toISOString();
    await show({
      [epPath]: [{ status: 200, body: withTypes(all) }, { status: 200, body: withTypes(all, { collected_at: later }, 'Off') }],
      [postPath]: { status: 202, body: { status: 'accepted' } },
    });
    await confirm('Shut down');
    await screen.findByText(/Shut down sent at/);
    await vi.advanceTimersByTimeAsync(20_000);
    await screen.findByText('Power: Off');
    expect(screen.queryByText(/sent at/)).toBeNull();
  });

  it('cancels the follow-up reads when the panel closes', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const { server, refreshList, view } = await show({
      [epPath]: { status: 200, body: withTypes(all) },
      [postPath]: { status: 202, body: { status: 'accepted' } },
    });
    await confirm('Power on');
    await screen.findByText(/Power on sent at/);
    const before = gets(server);
    view.unmount();
    await vi.advanceTimersByTimeAsync(75_000);
    expect(gets(server)).toBe(before);
    expect(refreshList).not.toHaveBeenCalled();
  });

  it('starts no follow-up when the 202 arrives after the panel closed', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let release!: (r: Response) => void;
    const { server, refreshList, view } = await show({ [epPath]: { status: 200, body: withTypes(all) } });
    const fetchFn = vi.mocked(fetch);
    const answer = fetchFn.getMockImplementation()!;
    fetchFn.mockImplementation(async (path, init) =>
      init?.method === 'POST' ? new Promise<Response>((r) => (release = r)) : answer(path as string, init),
    );
    await confirm('Power on');
    const before = gets(server);
    view.unmount();
    release(new Response(JSON.stringify({ status: 'accepted' }), { status: 202, headers: { 'Content-Type': 'application/json' } }));
    await vi.advanceTimersByTimeAsync(75_000);
    expect(gets(server)).toBe(before);
    expect(refreshList).not.toHaveBeenCalled();
  });
});
