import { fireEvent, render, screen, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import Fleet from './Fleet.svelte';
import { Chosen } from '../workspace/chosen.svelte';
import type { FleetSource } from './fleet';
import { RedfishStatus } from './status.svelte';

const ws = '/api/workspaces/w1';
const statusPath = `GET ${ws}/redfish/status`;
const subtree = `POST ${ws}/hosts/filter?limit=1000`;
const at = '2026-12-04T10:00:00Z';

const host = (id: string, name: string, env: string | null = 'lab') => ({
  id,
  folderId: 'f1',
  name,
  environment: { value: env, source: env ? 'folder' : 'default' },
  tags: { own: [], inherited: { value: [], source: 'default' } },
});
const row = (hostId: string, over: Record<string, unknown> = {}) => ({
  host_id: hostId,
  endpoint_id: `${hostId}-e1`,
  state: 'ok',
  power: 'On',
  health: 'OK',
  alerts: 0,
  collected_at: at,
  stale: false,
  ...over,
});

// One host for each case, in no particular order.
const hosts: Reply = {
  status: 200,
  body: {
    hosts: [
      host('h1', 'on-01', 'prod'),
      host('h2', 'off-01'),
      host('h3', 'warn-01'),
      host('h4', 'nobmc-01'),
      host('h5', 'fail-01'),
      host('h6', 'crit-01'),
      host('h7', 'stale-01'),
    ],
    next: null,
  },
};
const status: Reply = {
  status: 200,
  body: [
    row('h1'),
    row('h1', { endpoint_id: 'h1-e2', alerts: 1 }),
    row('h2', { power: 'Off', collected_at: '2026-12-04T09:00:00Z' }),
    row('h3', { health: 'Warning', alerts: 3 }),
    row('h5', { state: 'unreachable', power: '', health: '', collected_at: null }),
    row('h6', { health: 'Critical', alerts: 2 }),
    row('h7', { stale: true }),
  ],
};

afterEach(() => vi.unstubAllGlobals());

async function start(routes: Record<string, Reply | Reply[]>, source: FleetSource = { kind: 'folder', id: 'f1', name: 'Frankfurt' }) {
  const server = fakeServer({ [statusPath]: status, ...routes });
  const api = new Api(() => {});
  const store = new RedfishStatus(api, 'w1', () => new Date('2026-12-04T10:01:00Z'));
  await store.refresh();
  const onSelect = vi.fn();
  const onBack = vi.fn();
  render(Fleet, { context: apiContext(api), props: { workspace: 'w1', source, status: store, currentHost: 'h3', onSelect, onBack } });
  return { server, store, onSelect, onBack };
}

const names = () =>
  within(screen.getByRole('table'))
    .getAllByRole('row')
    .slice(1)
    .map((r) => r.querySelector('.lr-hostrow__name')!.textContent);
const header = (name: string) => screen.getByRole('columnheader', { name: new RegExp(`^${name}`) });
const rowOf = (name: string) => screen.getByRole('button', { name }).closest('tr')!;

describe('Fleet', () => {
  it("reads a folder's whole subtree once and lists it worst first, hosts without a BMC last", async () => {
    const { server } = await start({ [subtree]: hosts });
    await screen.findByRole('table');
    expect(server.bodyOf('POST', `${ws}/hosts/filter?limit=1000`)).toEqual({ filter: { field: 'folder', op: 'under', value: 'f1' } });
    expect(server.calls.filter((c) => c.method === 'POST')).toHaveLength(1);
    expect(names()).toEqual(['fail-01', 'crit-01', 'warn-01', 'stale-01', 'off-01', 'on-01', 'nobmc-01']);
    expect(header('Status')).toHaveAttribute('aria-sort', 'descending');
    expect(header('Host')).not.toHaveAttribute('aria-sort');
    expect(screen.getByRole('heading', { name: 'Hardware status: Frankfurt' })).toBeInTheDocument();
    expect(screen.getByText('7 hosts')).toBeInTheDocument();

    expect(within(rowOf('on-01')).getByText('2 BMCs')).toBeInTheDocument();
    expect(within(rowOf('on-01')).getByText('1')).toBeInTheDocument(); // alerts summed over both BMCs
    expect(within(rowOf('nobmc-01')).getByText('No BMC')).toBeInTheDocument();
    expect(within(rowOf('stale-01')).getByText('stale')).toBeInTheDocument();
    expect(within(rowOf('fail-01')).getByText('BMC unreachable')).toBeInTheDocument();
    expect(rowOf('warn-01')).toHaveAttribute('aria-current', 'true');
  });

  it.each<[string, FleetSource, string, string]>([
    ['a smart folder', { kind: 'smart', id: 's1', name: 'Racked' }, `GET ${ws}/smart-folders/s1/hosts?limit=1000`, 'Racked'],
    ['Unfiled', { kind: 'unfiled' }, `GET ${ws}/hosts?unfiled=true&limit=1000`, 'Unfiled'],
  ])('reads %s from its own route', async (_, source, route, title) => {
    await start({ [route]: hosts }, source);
    expect(await screen.findAllByRole('row')).toHaveLength(8);
    expect(screen.getByRole('heading', { name: `Hardware status: ${title}` })).toBeInTheDocument();
  });

  it('says when only the first 1,000 hosts are shown', async () => {
    await start({ [subtree]: { status: 200, body: { hosts: [host('h1', 'on-01')], next: 'c2' } } });
    expect(await screen.findByText('Showing the first 1,000 hosts. Narrow it with a smart folder.')).toBeInTheDocument();
  });

  it('lists at most 1,000 hosts even if the server sends more', async () => {
    const many = Array.from({ length: 1001 }, (_, i) => host(`x${i}`, `host-${i}`));
    await start({ [subtree]: { status: 200, body: { hosts: many, next: null } } });
    expect(await screen.findAllByRole('row')).toHaveLength(1001);
    expect(screen.getByText(/Showing the first 1,000 hosts/)).toBeInTheDocument();
    // A thousand rows take several seconds when the whole suite runs at once.
  }, 20_000);

  it('sorts by each column, flips on a second click, and keeps hosts without a BMC last', async () => {
    await start({ [subtree]: hosts });
    await screen.findByRole('table');
    const click = (name: string) => fireEvent.click(within(header(name)).getByRole('button'));

    await click('Host');
    expect(header('Host')).toHaveAttribute('aria-sort', 'ascending');
    expect(header('Status')).not.toHaveAttribute('aria-sort');
    expect(names()).toEqual(['crit-01', 'fail-01', 'off-01', 'on-01', 'stale-01', 'warn-01', 'nobmc-01']);
    await click('Host');
    expect(header('Host')).toHaveAttribute('aria-sort', 'descending');
    expect(names()).toEqual(['warn-01', 'stale-01', 'on-01', 'off-01', 'fail-01', 'crit-01', 'nobmc-01']);

    await click('Power');
    expect(header('Power')).toHaveAttribute('aria-sort', 'descending');
    expect(names()).toEqual(['fail-01', 'off-01', 'crit-01', 'on-01', 'stale-01', 'warn-01', 'nobmc-01']);

    await click('Health');
    expect(names().slice(0, 2)).toEqual(['crit-01', 'warn-01']);

    await click('Alerts');
    expect(names().slice(0, 3)).toEqual(['warn-01', 'crit-01', 'on-01']);

    await click('Last poll');
    expect(header('Last poll')).toHaveAttribute('aria-sort', 'ascending');
    // Never polled first, then the oldest poll.
    expect(names().slice(0, 2)).toEqual(['fail-01', 'off-01']);
  });

  it('filters by name and by problems', async () => {
    await start({ [subtree]: hosts });
    await screen.findByRole('table');
    await fireEvent.input(screen.getByLabelText('Filter by name'), { target: { value: 'O' } });
    expect(names()).toEqual(['off-01', 'on-01', 'nobmc-01']);
    expect(screen.getByText('3 of 7 hosts')).toBeInTheDocument();

    await fireEvent.input(screen.getByLabelText('Filter by name'), { target: { value: '' } });
    await fireEvent.click(screen.getByLabelText('Problems only'));
    expect(names()).toEqual(['fail-01', 'crit-01', 'warn-01', 'stale-01', 'off-01']);

    await fireEvent.input(screen.getByLabelText('Filter by name'), { target: { value: 'zzz' } });
    expect(screen.getByText('No host matches the filter.')).toBeInTheDocument();
  });

  it('selects a host with its button and goes back to the tabs', async () => {
    const { onSelect, onBack } = await start({ [subtree]: hosts });
    await fireEvent.click(await screen.findByRole('button', { name: 'off-01' }));
    expect(onSelect).toHaveBeenCalledWith(expect.objectContaining({ id: 'h2', name: 'off-01' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Back to tabs' }));
    expect(onBack).toHaveBeenCalled();
  });

  it('shows a failed host list and retries it', async () => {
    const { server } = await start({ [subtree]: [{ status: 500, body: { error: 'Something broke.' } }, hosts] });
    expect(await screen.findByRole('alert')).toHaveTextContent('Something broke.');
    await fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('table')).toBeInTheDocument();
    expect(server.calls.filter((c) => c.method === 'POST')).toHaveLength(2);
  });

  it('keeps the last status and says so when a refresh fails', async () => {
    const { store } = await start({ [subtree]: hosts, [statusPath]: [status, { status: 500, body: { error: 'down' } }] });
    await screen.findByRole('table');
    await store.refresh();
    expect(await screen.findByText(/Status could not refresh; showing the last read\./)).toBeInTheDocument();
    expect(names()[0]).toBe('fail-01');
  });

  it('renders a hostile host name as text', async () => {
    await start({ [subtree]: { status: 200, body: { hosts: [host('h9', '<img src=x onerror=alert(1)>')], next: null } } });
    expect(await screen.findByRole('button', { name: '<img src=x onerror=alert(1)>' })).toBeInTheDocument();
    expect(document.querySelector('table img')).toBeNull();
  });
});

describe('choosing hosts in the fleet table', () => {
  it('has a box per row, a Shift range and one for all shown', async () => {
    const chosen = new Chosen();
    const many = ['a', 'b', 'c'].map((n) => host(n, `${n}-01`));
    fakeServer({ [statusPath]: status, [subtree]: { status: 200, body: { hosts: many, next: null } } });
    const api = new Api(() => {});
    const store = new RedfishStatus(api, 'w1');
    const props = { workspace: 'w1', source: { kind: 'folder' as const, id: 'f1', name: 'F' }, status: store, onSelect: vi.fn(), onBack: vi.fn() };
    render(Fleet, { context: apiContext(api), props: { ...props, chosen, onEditChosen: vi.fn() } });
    const box = (name: string) => screen.findByRole('checkbox', { name });
    await fireEvent.click(await box('Choose a-01'));
    await fireEvent.click(await box('Choose c-01'), { shiftKey: true });
    expect([...chosen.ids].sort()).toEqual(['a', 'b', 'c']);
    expect(screen.getByRole('button', { name: 'Edit 3 hosts…' })).toBeInTheDocument();
    await fireEvent.click(await box('Choose all shown hosts'));
    expect(chosen.size).toBe(0);
  });
});
