import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import Reports from './Reports.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

afterEach(() => vi.unstubAllGlobals());

const base = '/api/workspaces/w1/reports';
const workspaces = (role: string, extra: Record<string, unknown> = {}): Reply => ({
  status: 200,
  body: { workspaces: [{ id: 'w1', name: 'Client A', role, ...extra }] },
});
const rows = (list: unknown[], more = false): Reply => ({ status: 200, body: { rows: list, more } });
const gap = { id: 'h1', name: 'db-01', environment: 'prod', missing: ['ssh', 'bmc'] };

async function start(routes: Record<string, Reply | Reply[]>) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: operator }, ...routes });
  const api = new Api(() => {});
  await api.session();
  render(Reports, { context: apiContext(api) });
  return server;
}

const choose = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const options = () => within(screen.getByLabelText('Report')).getAllByRole('option').map((o) => o.textContent);
const csv = () => screen.getByRole('link', { name: 'Download CSV' });

describe('reports page', () => {
  it.each([
    ['operator', {}],
    ['viewer', { scope: 'folders' }],
  ])('offers a %s only the hosts without a login', async (role, extra) => {
    await start({ 'GET /api/workspaces': workspaces(role, extra), [`GET ${base}/hosts-without-login`]: rows([gap]) });
    const table = await screen.findByRole('table');
    expect(options()).toEqual(['Hosts without a saved login']);
    expect(within(table).getByRole('link', { name: 'db-01' })).toHaveAttribute('href', '/?w=w1&host=h1');
    expect(within(table).getByText('SSH, BMC')).toBeInTheDocument();
    expect(csv()).toHaveAttribute('href', `${base}/hosts-without-login/csv`);
    expect(screen.queryByRole('button', { name: 'Show report' })).not.toBeInTheDocument();
  });

  it('gives an admin all four, with days in the query and the CSV, and says when rows are left out', async () => {
    const old = {
      id: 'c1',
      name: 'DC1 root',
      kind: 'ssh',
      secretType: 'password',
      username: 'root',
      changedAt: '2026-01-02T03:04:05Z',
      hosts: [{ id: 'h1', name: 'db-01', inherited: true }],
      hostTotal: 60,
    };
    await start({
      'GET /api/workspaces': workspaces('admin'),
      [`GET ${base}/hosts-without-login`]: rows([]),
      [`GET ${base}/old-credentials?days=90`]: rows([old], true),
      [`GET ${base}/quiet-hosts?days=30`]: rows([{ id: 'h2', name: 'web-01', last: null }]),
      [`GET ${base}/quiet-hosts?days=90`]: rows([]),
    });
    expect(await screen.findByText('Nothing to list.')).toBeInTheDocument();
    expect(options()).toHaveLength(4);
    await choose('Report', 'old-credentials');
    const table = await screen.findByRole('table');
    expect(within(table).getByRole('link', { name: 'DC1 root' })).toHaveAttribute('href', '/credentials?w=w1');
    expect(within(table).getByText('(inherited)')).toBeInTheDocument();
    expect(within(table).getByText('Showing 1 of 60 hosts.')).toBeInTheDocument();
    expect(screen.getByText(/Only the first 1 rows/)).toBeInTheDocument();
    expect(csv()).toHaveAttribute('href', `${base}/old-credentials/csv?days=90`);
    await choose('Report', 'quiet-hosts');
    await screen.findByText('Nothing to list.');
    await fireEvent.input(screen.getByLabelText('No connection for (days)'), { target: { value: '0' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Show report' }));
    expect(screen.getByRole('alert')).toHaveTextContent('1 to 3650');
    await fireEvent.input(screen.getByLabelText('No connection for (days)'), { target: { value: '30' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Show report' }));
    expect(await screen.findByText('Never')).toBeInTheDocument();
    expect(csv()).toHaveAttribute('href', `${base}/quiet-hosts/csv?days=30`);
  });

  it('lists connections of the chosen days, the last one included', async () => {
    const q = new URLSearchParams({ from: new Date('2026-12-01T00:00').toISOString(), to: new Date('2026-12-04T00:00').toISOString() });
    const connection = { time: '2026-12-02T10:00:00Z', user: { id: 'u2', name: 'oper' }, host: { id: 'h9' }, kind: 'SSH', address: '10.0.0.1' };
    const server = await start({
      'GET /api/workspaces': workspaces('admin'),
      [`GET ${base}/hosts-without-login`]: rows([]),
      [`GET ${base}/connections`]: rows([]),
      [`GET ${base}/connections?${q}`]: rows([connection]),
    });
    await screen.findByText('Nothing to list.');
    await choose('Report', 'connections');
    await screen.findByText('Nothing to list.');
    await fireEvent.input(screen.getByLabelText('From'), { target: { value: '2026-12-01' } });
    await fireEvent.input(screen.getByLabelText('To (included)'), { target: { value: '2026-12-03' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Show report' }));
    const table = await screen.findByRole('table');
    expect(within(table).getByText('h9 (deleted)')).toBeInTheDocument();
    expect(csv()).toHaveAttribute('href', `${base}/connections/csv?${q}`);
    expect(server.calls.at(-1)!.path).toBe(`${base}/connections?${q}`);
  });

  it('shows the server’s refusal and tries again', async () => {
    await start({
      'GET /api/workspaces': workspaces('operator'),
      [`GET ${base}/hosts-without-login`]: [{ status: 429, body: { error: 'The audit log is being read by others.' } }, rows([gap])],
    });
    expect(await screen.findByRole('alert')).toHaveTextContent('being read by others');
    await fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(screen.getByRole('table')).toBeInTheDocument());
  });
});
