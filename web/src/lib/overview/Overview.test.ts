import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import Overview from './Overview.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

afterEach(() => vi.unstubAllGlobals());

const base = '/api/workspaces/w1';
const now = '2026-12-25T12:00:00Z';
const fresh = '2026-12-25T11:58:00Z';
const old = '2026-12-25T09:00:00Z';

const workspaces = (role: string): Reply => ({ status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', role }] } });
const host = (id: string, name: string, extra: Record<string, unknown> = {}) => ({
  id,
  name,
  folderId: '',
  environment: 'lab',
  endpointId: 'e1',
  chosen: true,
  checked: fresh,
  seen: fresh,
  stale: false,
  reason: '',
  findings: [],
  problems: [],
  hardware: '',
  hardwareAt: '',
  hardwareStale: false,
  ...extra,
});
const list = [
  host('h1', 'fine'),
  host('h2', 'full', { environment: 'prod', problems: [{ kind: 'disk', detail: '', since: old, until: '' }] }),
  host('h3', 'locked', { reason: 'login_refused', seen: old, stale: true }),
  host('h4', 'aged', { seen: old, checked: old, stale: true, findings: [{ kind: 'memory', state: 'ok', detail: '' }], hardware: 'OK', hardwareAt: old, hardwareStale: true }),
  host('h5', 'left', { chosen: false, checked: '', seen: '' }),
  host('h6', 'partly', { findings: [{ kind: 'services', state: 'unknown', detail: 'the host has no systemd' }] }),
];
const overview = (extra: Record<string, unknown> = {}): Reply => ({
  status: 200,
  body: { hosts: list, more: false, enabled: true, pausedReason: '', pausedSince: '', lastRound: fresh, now, ...extra },
});

async function start(role: string, routes: Record<string, Reply | Reply[]> = {}) {
  const server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    'GET /api/workspaces': workspaces(role),
    [`GET ${base}/overview`]: overview(),
    ...routes,
  });
  const api = new Api(() => {});
  await api.session();
  render(Overview, { context: apiContext(api) });
  return server;
}

const table = () => screen.findByRole('table', { name: 'Hosts' });
const names = () =>
  within(screen.getByRole('table', { name: 'Hosts' }))
    .getAllByRole('link')
    .map((a) => a.textContent);
const row = (name: string) => screen.getByRole('link', { name }).closest('tr')!;

describe('overview of all hosts', () => {
  it('says OK only of a fresh, chosen host without anything wrong, problems first', async () => {
    await start('viewer');
    await table();
    expect(names()).toEqual(['full', 'locked', 'aged', 'fine', 'partly', 'left']);
    expect(row('fine')).toHaveTextContent('OK');
    expect(row('partly')).toHaveTextContent('OK, 1 not known');
    expect(row('aged')).toHaveTextContent('Old answer (3 h ago)');
    expect(row('aged').querySelector('.lr-badge')).not.toHaveTextContent('OK');
    expect(row('aged')).toHaveTextContent('Not known (was OK 3 h ago)');
    expect(row('locked')).toHaveTextContent('Could not be checked');
    expect(row('locked')).toHaveTextContent('the host refused the login');
    expect(row('left')).toHaveTextContent('Not checked');
    expect(row('full')).toHaveTextContent('Problem (1)');
    expect(screen.getByRole('link', { name: 'fine' })).toHaveAttribute('href', '/?w=w1&host=h1');
  });

  it('lists an unknown answer as not known, and only the alert’s name without a detail', async () => {
    await start('viewer');
    await table();
    await fireEvent.click(screen.getByRole('button', { name: 'Details of partly' }));
    expect(screen.getByText('Service failed').closest('li')).toHaveTextContent('not known: the host has no systemd');
    await fireEvent.click(screen.getByRole('button', { name: 'Details of full' }));
    expect(screen.getByText('Disk nearly full', { selector: 'span' }).closest('li')!.textContent).toMatch(/^\s*Disk nearly full\s*since/);
  });

  it('filters by tile, name and environment and sorts by a header', async () => {
    await start('viewer');
    await table();
    await fireEvent.click(screen.getByRole('button', { name: /Could not be checked$/ }));
    expect(names()).toEqual(['locked']);
    await fireEvent.click(screen.getByRole('button', { name: /Could not be checked$/ }));
    await fireEvent.input(screen.getByLabelText('Find by name'), { target: { value: 'f' } });
    expect(names()).toEqual(['full', 'fine', 'left']);
    await fireEvent.input(screen.getByLabelText('Find by name'), { target: { value: '' } });
    await fireEvent.change(screen.getByLabelText('Environment'), { target: { value: 'prod' } });
    expect(names()).toEqual(['full']);
    await fireEvent.change(screen.getByLabelText('Environment'), { target: { value: '' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Host' }));
    expect(names()).toEqual(['aged', 'fine', 'full', 'left', 'locked', 'partly']);
  });

  it('has no admin controls for a viewer', async () => {
    await start('viewer', { [`GET ${base}/overview`]: overview({ enabled: false }) });
    await table();
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Try again/ })).not.toBeInTheDocument();
    expect(screen.getByText(/Alerts are off/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /under Alerts/ })).not.toBeInTheDocument();
  });

  it('lets an admin choose hosts, says plainly what that does, and tries again', async () => {
    const server = await start('admin', {
      [`POST ${base}/alerts/targets`]: { status: 204 },
      [`POST ${base}/alerts/hosts/h3/retry`]: { status: 204 },
      [`GET ${base}/overview`]: overview({ pausedReason: 'sealed', pausedSince: old }),
    });
    await table();
    expect(screen.getByText(/the vault is sealed/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Try again on locked' }));
    expect(await screen.findByText('locked is tried again in a moment.')).toBeInTheDocument();
    await fireEvent.click(screen.getByLabelText('Choose all shown hosts'));
    expect(screen.getByText('6 chosen')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Check these hosts' }));
    const dialog = screen.getByRole('dialog', { name: 'Check 6 hosts?' });
    expect(dialog).toHaveTextContent('logs in to these hosts by itself about every 5 minutes');
    expect(dialog).toHaveTextContent('never uses sudo');
    expect(dialog).toHaveTextContent('on behalf of you');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Check 6 hosts' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(server.bodyOf('POST', `${base}/alerts/targets`)).toEqual({ hosts: ['h1', 'h2', 'h3', 'h4', 'h5', 'h6'], folders: [], add: true });
  });

  it('draws many hosts in steps', async () => {
    const many = Array.from({ length: 450 }, (_, i) => host(`m${i}`, `node-${i}`));
    await start('viewer', { [`GET ${base}/overview`]: overview({ hosts: many }) });
    await table();
    expect(names()).toHaveLength(200);
    await fireEvent.click(screen.getByRole('button', { name: 'Show more' }));
    expect(names()).toHaveLength(400);
  });

  it('refuses an answer of the wrong shape', async () => {
    await start('viewer', { [`GET ${base}/overview`]: overview({ hosts: [{ id: 'h1', name: 'x' }] }) });
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByRole('table')).not.toBeInTheDocument();
  });
});
