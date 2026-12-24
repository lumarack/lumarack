import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import RedfishStatus from './RedfishStatus.svelte';
import Workspace from './Workspace.svelte';

const replaceState = vi.hoisted(() => vi.fn());
vi.mock('$app/navigation', () => ({ replaceState }));

const ws = '/api/workspaces/w1';
const epPath = `GET ${ws}/hosts/h1/endpoints/e1/redfish`;
/** Numbers as the browser's locale writes them. */
const num = (n: number) => n.toLocaleString(undefined, { maximumFractionDigits: 1 });
const recent = () => new Date(Date.now() - 3 * 60_000).toISOString();

const row = (over: Record<string, unknown> = {}) => ({
  host_id: 'h1',
  endpoint_id: 'e1',
  state: 'ok',
  power: 'On',
  health: 'Warning',
  alerts: 1,
  collected_at: recent(),
  stale: false,
  ...over,
});

const reading = (name: string, value: number | null, units = 'Cel', health = 'OK') => ({ name, value, units, health });

const status = (over: Record<string, unknown> = {}, snap: Record<string, unknown> = {}) => ({
  host_id: 'h1',
  endpoint_id: 'e1',
  state: 'ok',
  collected_at: recent(),
  stale: false,
  snapshot: {
    systems: [
      {
        id: 'System.Embedded.1',
        power_state: 'On',
        health: 'OK',
        health_rollup: 'Warning',
        conditions: [{ severity: 'Warning', message_id: 'PSU0001', message: 'PSU 1 lost input', timestamp: '2026-12-04T09:00:00Z' }],
      },
    ],
    chassis: [
      {
        id: 'System.Embedded.1',
        health: 'OK',
        health_rollup: 'OK',
        conditions: [],
        temperatures: [reading('Inlet Temp', 21.5), reading('Exhaust Temp', 38)],
        fans: [reading('Fan1A', 6120, 'RPM'), reading('Fan1B', null, 'RPM', '')],
      },
    ],
    dropped: 0,
    skipped: 0,
    ...snap,
  },
  ...over,
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('tree indicators', () => {
  beforeEach(() => history.replaceState(null, '', '/'));

  const host = (id: string, name: string, env: string | null) => ({
    id,
    folderId: 'f1',
    name,
    environment: { value: env, source: env ? 'folder' : 'default' },
    tags: { own: [], inherited: { value: [], source: 'default' } },
  });

  function routes(rows: unknown[]): Record<string, Reply> {
    return {
      'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', color: '', role: 'viewer' }] } },
      [`GET ${ws}/folders`]: { status: 200, body: { folders: [{ id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 }] } },
      [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
      [`GET ${ws}/hosts?folder=f1&limit=500`]: {
        status: 200,
        body: { hosts: [host('h1', 'db-01', 'prod'), host('h2', 'web-01', 'lab'), host('h3', 'app-01', null)], next: null },
      },
      [`GET ${ws}/hosts?unfiled=true&limit=500`]: { status: 200, body: { hosts: [], next: null } },
      [`GET ${ws}/redfish/status`]: { status: 200, body: rows },
    };
  }

  it('shows each host’s worst status as an icon with words, and nothing without a BMC', async () => {
    const server = fakeServer(
      routes([row(), row({ host_id: 'h2', state: 'auth_failed', power: '', health: '', alerts: 0, collected_at: null })]),
    );
    render(Workspace, { context: apiContext(new Api(() => {})) });
    await fireEvent.click(await screen.findByRole('treeitem', { name: 'Frankfurt' }));

    const db = await screen.findByRole('treeitem', { name: /db-01/ });
    await waitFor(() => expect(db).toHaveAccessibleName('db-01 Redfish: power on, health warning, 1 alert prod'));
    const dbIcon = db.querySelector('.lr-status')!;
    expect(dbIcon).toHaveAttribute('data-indicator', 'warning');
    expect(dbIcon).toHaveClass('lr-status--warn');
    expect(dbIcon).toHaveAttribute('title', 'Redfish: power on, health warning, 1 alert');

    const web = screen.getByRole('treeitem', { name: /web-01/ });
    expect(web).toHaveAccessibleName('web-01 Redfish: status unavailable: BMC refused the credential lab');
    expect(web.querySelector('.lr-status')).toHaveAttribute('data-indicator', 'failing');

    expect(screen.getByRole('treeitem', { name: /app-01/ }).querySelector('.lr-status')).toBeNull();
    // A refresh is silent: no live region in the tree.
    expect(screen.getByRole('tree').querySelector('[aria-live], [role="status"], [role="alert"]')).toBeNull();
    expect(server.calls.filter((c) => c.path === `${ws}/redfish/status`)).toHaveLength(1);
  });
});

describe('RedfishStatus', () => {
  const workspace = { id: 'w1', name: 'Client A', role: 'viewer' as const, runFleet: false };

  function show() {
    return render(RedfishStatus, { context: apiContext(new Api(() => {})), props: { workspace, hostId: 'h1', endpointId: 'e1', hostName: 'db-01' } });
  }

  const section = () => screen.getByRole('region', { name: 'Redfish status' });

  it('shows the last poll, systems, alerts, temperatures and fans', async () => {
    fakeServer({ [epPath]: { status: 200, body: status() } });
    show();
    await screen.findByText('Last poll 3 min ago');
    const s = within(section());
    expect(s.getByText('Power: On')).toBeInTheDocument();
    expect(s.getByText('Health: Warning')).toBeInTheDocument();
    expect(s.getByText('PSU 1 lost input')).toBeInTheDocument();
    expect(s.getByText('PSU0001')).toBeInTheDocument();
    const temps = s.getByRole('table', { name: 'Temperatures' });
    expect(within(temps).getByRole('rowheader', { name: 'Inlet Temp' })).toBeInTheDocument();
    expect(within(temps).getByText(`${num(21.5)} °C`)).toBeInTheDocument();
    const fans = s.getByRole('table', { name: 'Fans' });
    expect(within(fans).getByText(`${num(6120)} RPM`)).toBeInTheDocument();
    expect(within(fans).getByText('No reading')).toBeInTheDocument();
    expect(s.queryByText('Stale')).toBeNull();
    expect(s.queryByText(/not shown/)).toBeNull();
  });

  it('marks stale data and says what a state means', async () => {
    fakeServer({ [epPath]: { status: 200, body: status({ state: 'auth_failed', stale: true }) } });
    show();
    await screen.findByText('Stale');
    expect(screen.getByText(/The BMC refused the credential. An admin must fix/)).toBeInTheDocument();
  });

  it.each([
    ['pin_unconfirmed', /the certificate is not confirmed/],
    ['no_profile', /An admin must assign one/],
    ['unknown', /Not collected yet/],
  ])('explains %s before the first poll', async (state, text) => {
    fakeServer({ [epPath]: { status: 200, body: status({ state, collected_at: null, snapshot: null }) } });
    show();
    await screen.findByText(text);
    expect(screen.getByText('Not polled yet')).toBeInTheDocument();
  });

  it('says when nothing is cached yet', async () => {
    fakeServer({ [epPath]: { status: 404, body: { error: 'No Redfish status for this endpoint.' } } });
    show();
    await screen.findByText('No Redfish status yet.');
  });

  it('renders a hostile message as text and clamps a long one until opened', async () => {
    const hostile = `<img src=x onerror="window.pwned=1"><b>bold</b> ${'x'.repeat(150)}`;
    fakeServer({
      [epPath]: {
        status: 200,
        body: status({}, {
          dropped: 2,
          systems: [
            {
              id: 'System.Embedded.1',
              power_state: 'Off',
              health: 'Critical',
              health_rollup: 'Critical',
              conditions: [{ severity: 'Critical', message_id: 'X1', message: hostile, timestamp: '' }],
            },
          ],
        }),
      },
    });
    show();
    const msg = await screen.findByText((_, el) => el?.classList.contains('message') === true);
    expect(msg.textContent).toBe(hostile);
    expect(section().querySelector('img, b')).toBeNull();
    expect(msg).toHaveClass('message--clamped');
    const more = screen.getByRole('button', { name: 'Show full message' });
    expect(more).toHaveAttribute('aria-expanded', 'false');
    await fireEvent.click(more);
    expect(msg).not.toHaveClass('message--clamped');
    expect(screen.getByRole('button', { name: 'Show less' })).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByText('Some items were not shown (BMC answer over limits).')).toBeInTheDocument();
  });

  it('folds long reading lists', async () => {
    const temps = Array.from({ length: 12 }, (_, i) => reading(`T${i}`, 30 + i));
    fakeServer({
      [epPath]: {
        status: 200,
        body: status({}, { chassis: [{ id: 'C1', health: 'OK', health_rollup: 'OK', conditions: [], temperatures: temps, fans: [] }] }),
      },
    });
    show();
    const table = await screen.findByRole('table', { name: 'Temperatures' });
    expect(within(table).getAllByRole('row')).toHaveLength(8);
    await fireEvent.click(screen.getByRole('button', { name: 'Show all 12 temperatures' }));
    expect(within(table).getAllByRole('row')).toHaveLength(12);
  });

  it('reads the cache again every 30 seconds and keeps the last status when a read fails', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const server = fakeServer({
      [epPath]: [{ status: 200, body: status() }, { status: 500, body: { error: 'Something went wrong on the server.' } }],
    });
    show();
    await screen.findByText('PSU 1 lost input');
    await vi.advanceTimersByTimeAsync(30_000);
    await screen.findByText(/Could not refresh the Redfish status: Something went wrong/);
    expect(screen.getByText('PSU 1 lost input')).toBeInTheDocument();
    expect(server.calls.filter((c) => c.method === 'GET')).toHaveLength(2);
  });

  it('reads nothing while it is not on screen, and reads again when it is back', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const server = fakeServer({ [epPath]: { status: 200, body: status() } });
    const view = show();
    await screen.findByText('PSU 1 lost input');
    await view.rerender({ visible: false });
    await vi.advanceTimersByTimeAsync(90_000);
    window.dispatchEvent(new Event('focus'));
    expect(server.calls).toHaveLength(1);
    await view.rerender({ visible: true });
    await vi.waitFor(() => expect(server.calls).toHaveLength(2));
  });

  it('stops reading when nobody is at the page', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const server = fakeServer({ [epPath]: { status: 200, body: status() } });
    show();
    await screen.findByText('PSU 1 lost input');
    window.dispatchEvent(new Event('keydown'));
    await vi.advanceTimersByTimeAsync(11 * 60_000);
    const n = server.calls.length;
    await vi.advanceTimersByTimeAsync(5 * 60_000);
    expect(server.calls).toHaveLength(n);
  });
});
