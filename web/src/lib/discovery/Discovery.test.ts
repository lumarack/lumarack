import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, operator, type Reply } from '../fake-server.test-util';
import Discovery from './Discovery.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

const base = '/api/workspaces/w1/discovery';
const workspaces = (role: string): Reply => ({
  status: 200,
  body: {
    workspaces: [
      { id: 'w1', name: 'Client A', role },
      { id: 'w2', name: 'Client B', role: 'viewer' },
    ],
  },
});
const ranges: Reply = { status: 200, body: [{ cidr: '10.0.0.0/16', created_at: '2026-12-01T10:00:00Z', created_by: 'u1' }] };
const noRuns: Reply = { status: 200, body: [] };

const hostile = '<img src=x onerror=alert(1)>';
const dell = {
  address: '10.0.1.5',
  type: 'bmc',
  vendor: 'dell',
  ports: [22, 443],
  ssh_banner: `SSH-2.0-‮evil\u0007${'A'.repeat(10 * 1024)}`,
  https: { status: 200, server: 'Apache', title: hostile },
  redfish: { vendor: 'Dell', product: hostile, redfish_version: '1.17.0' },
  ipmi: '2.0',
  tls: { fingerprint: 'SHA256:abc', key_type: 'RSA 2048', version: 'TLS 1.2' },
  suggest: { kind: 'bmc', port: 443, driver: 'idrac' },
  in_inventory: false,
};
const ssh = { address: '10.0.1.9', type: 'ssh', ports: [22], ssh_banner: 'SSH-2.0-OpenSSH_9.6', suggest: { kind: 'ssh', port: 22, driver: '' }, in_inventory: false };
const known = { ...ssh, address: '10.0.1.7', in_inventory: true };
const odd = { address: '10.0.1.8', type: 'unknown', ports: [80], in_inventory: false };

const run = (status: string, rows: unknown[], scanned = 254) => ({
  id: 'r1',
  cidr: '10.0.1.0/24',
  status,
  created_by: 'u2',
  started_at: '2026-12-05T10:00:00Z',
  finished_at: status === 'running' ? null : '2026-12-05T10:02:00Z',
  total: 254,
  scanned,
  skipped: 0,
  found: rows.length,
  rows,
});
const summary = (r: ReturnType<typeof run>) => ({ ...r, rows: undefined });

function routes(role: string, extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/session': { status: 200, body: role === 'admin' ? admin : operator },
    'GET /api/workspaces': workspaces(role),
    [`GET ${base}/ranges`]: ranges,
    [`GET ${base}/runs`]: noRuns,
    [`GET ${base}/schedules`]: { status: 200, body: [] },
    ...extra,
  });
}

/** Renders the page with a signed-in client, so writes carry the session's CSRF token. */
async function start() {
  const api = new Api(() => {});
  await api.session();
  return render(Discovery, { context: apiContext(api) });
}

const type = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });

beforeEach(() => history.replaceState(null, '', '/discovery'));
afterEach(() => vi.unstubAllGlobals());

describe('discovery roles', () => {
  it('lets an operator read ranges and scan, without range controls', async () => {
    routes('operator');
    await start();
    expect(await screen.findByText('10.0.0.0/16')).toBeInTheDocument();
    expect(screen.getByLabelText('Range to scan')).toBeInTheDocument();
    expect(screen.queryByLabelText('Range to allow')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Remove/ })).not.toBeInTheDocument();
    // The viewer workspace is not offered.
    expect(screen.queryByRole('option', { name: /Client B/ })).not.toBeInTheDocument();
  });

  it('offers a viewer nothing and reads no discovery route', async () => {
    const server = routes('viewer');
    await start();
    expect(await screen.findByText('Discovery needs the operator or admin role in a workspace.')).toBeInTheDocument();
    expect(screen.queryByLabelText('Range to scan')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Start scan' })).not.toBeInTheDocument();
    expect(server.calls.some((c) => c.path.includes('/discovery'))).toBe(false);
  });

  it('lets an admin allow and remove ranges, with the CSRF token', async () => {
    const server = routes('admin', {
      [`POST ${base}/ranges`]: [
        { status: 400, body: { error: 'The range must be a canonical CIDR of IPv4 /8 to /32.', code: 'invalid' } },
        { status: 201, body: { cidr: '192.168.0.0/24', created_at: '2026-12-05T10:00:00Z', created_by: 'u1' } },
      ],
      [`DELETE ${base}/ranges/10.0.0.0%2F16`]: { status: 204 },
    });
    await start();
    await screen.findByText('10.0.0.0/16');

    // Refused on the client: nothing is sent.
    await type('Range to allow', '0.0.0.0/0');
    await fireEvent.click(screen.getByRole('button', { name: 'Allow range' }));
    expect(await screen.findByText('A range is at most an IPv4 /8 or an IPv6 /32.')).toBeInTheDocument();
    await type('Range to allow', '10.0.0.5/24');
    await fireEvent.click(screen.getByRole('button', { name: 'Allow range' }));
    expect(await screen.findByText(/Did you mean 10.0.0.0\/24\?/)).toBeInTheDocument();
    expect(server.writes()).toHaveLength(0);

    // Refused by the server: its message is shown.
    await type('Range to allow', '192.168.0.0/24');
    await fireEvent.click(screen.getByRole('button', { name: 'Allow range' }));
    expect(await screen.findByText('The range must be a canonical CIDR of IPv4 /8 to /32.')).toBeInTheDocument();

    await fireEvent.click(screen.getByRole('button', { name: 'Allow range' }));
    expect(await screen.findByText('192.168.0.0/24')).toBeInTheDocument();
    expect(server.bodyOf('POST', `${base}/ranges`)).toEqual({ cidr: '192.168.0.0/24' });

    await fireEvent.click(screen.getByRole('button', { name: 'Remove 10.0.0.0/16' }));
    await waitFor(() => expect(screen.queryByText('10.0.0.0/16')).not.toBeInTheDocument());
    for (const w of server.writes()) expect(new Headers(w.init.headers).get('X-CSRF-Token')).toBe('csrf-admin');
  });
});

describe('workspace switch', () => {
  it('drops a late answer for the workspace left', async () => {
    let release: (r: Response) => void = () => {};
    const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
    const answers: Record<string, () => Promise<Response>> = {
      'GET /api/session': async () => json(operator),
      'GET /api/workspaces': async () =>
        json({ workspaces: [{ id: 'w1', name: 'Client A', role: 'operator' }, { id: 'w2', name: 'Client B', role: 'operator' }] }),
      [`GET ${base}/ranges`]: () => new Promise((r) => (release = r)),
      [`GET ${base}/runs`]: async () => json([]),
      'GET /api/workspaces/w2/discovery/ranges': async () => json([{ cidr: '172.16.0.0/16', created_at: null }]),
      'GET /api/workspaces/w2/discovery/runs': async () => json([]),
      [`GET ${base}/schedules`]: async () => json([]),
      'GET /api/workspaces/w2/discovery/schedules': async () => json([]),
    };
    vi.stubGlobal('fetch', (path: string, init: RequestInit = {}) => answers[`${init.method ?? 'GET'} ${path}`]());
    await start();
    await fireEvent.change(await screen.findByLabelText('Workspace'), { target: { value: 'w2' } });
    expect(await screen.findByText('172.16.0.0/16')).toBeInTheDocument();
    release(json(ranges.body));
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByText('10.0.0.0/16')).not.toBeInTheDocument();
    expect(screen.getByText('172.16.0.0/16')).toBeInTheDocument();
  });
});

describe('scanning', () => {
  it('says discovery is off without ranges and shows a server refusal', async () => {
    routes('operator', {
      [`GET ${base}/ranges`]: { status: 200, body: [] },
    });
    await start();
    expect(await screen.findByText('An admin must allow a range for discovery first.')).toBeInTheDocument();
    await type('Range to scan', '10.0.1.0/24');
    expect(screen.getByText('The range is not inside one range allowed for discovery.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start scan' })).toBeDisabled();
  });

  it('checks the size and containment before sending', async () => {
    routes('operator');
    await start();
    await screen.findByText('10.0.0.0/16');
    await type('Range to scan', '10.0.1.0/24');
    expect(screen.getByText('Scans 254 addresses.')).toBeInTheDocument();
    await type('Range to scan', '10.0.0.0/21');
    expect(screen.getByText(/at most 1,024 addresses/)).toBeInTheDocument();
    await type('Range to scan', '192.168.1.0/24');
    expect(screen.getByText('The range is not inside one range allowed for discovery.')).toBeInTheDocument();
    await type('Range to scan', 'example.com/24');
    expect(screen.getByText('Enter one CIDR such as 10.0.0.0/24.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start scan' })).toBeDisabled();
  });

  it('shows a refused start', async () => {
    routes('operator', {
      [`POST ${base}/runs`]: { status: 409, body: { error: 'A scan is already running in this workspace.', code: 'busy' } },
    });
    await start();
    await screen.findByText('10.0.0.0/16');
    await type('Range to scan', '10.0.1.0/24');
    await fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('A scan is already running in this workspace.');
  });

  it('starts a scan, shows progress and cancels it', async () => {
    const live = run('running', [ssh], 10);
    const server = routes('operator', {
      [`POST ${base}/runs`]: { status: 202, body: run('running', [], 0) },
      [`GET ${base}/runs/r1`]: [{ status: 200, body: live }, { status: 200, body: run('cancelled', [ssh], 12) }],
      [`POST ${base}/runs/r1/cancel`]: { status: 202, body: { status: 'cancelling' } },
      [`GET ${base}/runs`]: [noRuns, { status: 200, body: [summary(live)] }],
    });
    await start();
    await screen.findByText('10.0.0.0/16');
    await type('Range to scan', '10.0.1.0/24');
    await fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));

    expect(await screen.findByText('Running: 10 of 254 scanned, 1 found, 0 skipped.')).toBeInTheDocument();
    expect(screen.getByRole('progressbar', { name: 'Scan progress' })).toHaveAttribute('value', '10');
    expect(server.bodyOf('POST', `${base}/runs`)).toEqual({ cidr: '10.0.1.0/24' });
    // Rows already found show while it runs, but nothing can be added yet.
    expect(screen.getByRole('cell', { name: 'SSH host' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Add .* selected/ })).not.toBeInTheDocument();

    await fireEvent.click(screen.getByRole('button', { name: 'Cancel scan' }));
    expect(await screen.findByText(/Cancelled; the results are partial: 12 of 254 scanned/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cancel scan' })).not.toBeInTheDocument();
    expect(server.calls.some((c) => c.method === 'POST' && c.path === `${base}/runs/r1/cancel`)).toBe(true);
    for (const w of server.writes()) expect(new Headers(w.init.headers).get('X-CSRF-Token')).toBe('csrf-operator');
  });
});

describe('results', () => {
  function finished(rows: unknown[], extra: Record<string, Reply | Reply[]> = {}) {
    const done = run('done', rows);
    return routes('operator', {
      [`GET ${base}/runs`]: { status: 200, body: [summary(done)] },
      [`GET ${base}/runs/r1`]: { status: 200, body: done },
      ...extra,
    });
  }

  async function open() {
    await start();
    await fireEvent.click(await screen.findByRole('button', { name: '10.0.1.0/24: show results' }));
  }

  it('renders hostile device strings as cut, literal text', async () => {
    finished([dell]);
    await open();
    expect((await screen.findAllByText(hostile)).length).toBeGreaterThan(0);
    expect(document.querySelector('img[src="x"]')).toBeNull();
    expect(document.body.innerHTML).not.toContain('‮');
    expect(document.body.innerHTML).not.toContain('\u0007');
    const banner = screen.getByText(/^SSH-2\.0-evil/);
    expect(banner.textContent).toBe(`SSH-2.0-evil${'A'.repeat(64 - 'SSH-2.0-evil'.length)}`);
    expect(screen.getByText('Dell')).toBeInTheDocument();
  });

  it('cannot select rows in the inventory or of an unknown type, and filters by type', async () => {
    finished([dell, known, odd]);
    await open();
    expect(await screen.findByRole('checkbox', { name: 'Select 10.0.1.7' })).toBeDisabled();
    expect(screen.getByRole('checkbox', { name: 'Select 10.0.1.8' })).toBeDisabled();
    expect(screen.getByText('In inventory')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Select all shown rows that can be added' }));
    expect(screen.getByRole('checkbox', { name: 'Select 10.0.1.5' })).toBeChecked();
    expect(screen.getByRole('checkbox', { name: 'Select 10.0.1.7' })).not.toBeChecked();
    expect(screen.getByRole('button', { name: 'Add 1 selected' })).toBeEnabled();

    await fireEvent.change(screen.getByLabelText('Show type'), { target: { value: 'ssh' } });
    expect(screen.queryByRole('checkbox', { name: 'Select 10.0.1.5' })).not.toBeInTheDocument();
    expect(screen.getByText('1 of 3 shown, 1 selected')).toBeInTheDocument();
  });

  it('adds the picked rows to a folder and shows each outcome', async () => {
    const server = finished([dell, ssh], {
      'GET /api/workspaces/w1/folders': {
        status: 200,
        body: { folders: [{ id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 }, { id: 'f3', parentId: 'f1', name: 'DC1', sortOrder: 0 }] },
      },
      [`POST ${base}/runs/r1/add`]: {
        status: 200,
        body: { results: [{ address: '10.0.1.5', outcome: 'added', host_id: 'h9' }, { address: '10.0.1.9', outcome: 'exists' }] },
      },
    });
    await open();
    await fireEvent.click(await screen.findByRole('checkbox', { name: 'Select all shown rows that can be added' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Add 2 selected' }));

    const dialog = await screen.findByRole('dialog', { name: 'Add discovered devices' });
    expect(within(dialog).getByText('Adds 2 hosts: 1 with a BMC endpoint, 1 with an SSH endpoint.')).toBeInTheDocument();
    expect(within(dialog).getByText(/no credential is sent to a BMC until an admin has fetched and confirmed its certificate/)).toBeInTheDocument();
    const folder = await within(dialog).findByLabelText('Folder');
    expect(within(folder).getByRole('option', { name: 'Frankfurt / DC1' })).toBeInTheDocument();
    await fireEvent.change(folder, { target: { value: 'f3' } });
    await fireEvent.input(within(dialog).getByLabelText('Name for 10.0.1.5'), { target: { value: '  idrac-dc1-01 ' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Add 2 hosts' }));

    expect(await within(dialog).findByText('1 of 2 added.')).toBeInTheDocument();
    expect(within(dialog).getByText(/Already in the inventory, skipped/)).toBeInTheDocument();
    // Only the folder, the addresses and the names: never a port, driver or profile.
    expect(server.bodyOf('POST', `${base}/runs/r1/add`)).toEqual({
      folder_id: 'f3',
      items: [
        { address: '10.0.1.5', name: 'idrac-dc1-01' },
        { address: '10.0.1.9', name: '10.0.1.9' },
      ],
    });
    const add = server.calls.find((c) => c.path === `${base}/runs/r1/add`)!;
    expect(new Headers(add.init.headers).get('X-CSRF-Token')).toBe('csrf-operator');
  });

  it('refuses an add without a name', async () => {
    finished([ssh], { 'GET /api/workspaces/w1/folders': { status: 200, body: { folders: [] } } });
    await open();
    await fireEvent.click(await screen.findByRole('checkbox', { name: 'Select 10.0.1.9' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Add 1 selected' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add discovered devices' });
    await fireEvent.input(await within(dialog).findByLabelText('Name for 10.0.1.9'), { target: { value: '  ' } });
    expect(within(dialog).getByText('Every host needs a name.')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Add 1 host' })).toBeDisabled();
  });
});

describe('scheduled runs (T9.8b)', () => {
  const scheduled = (seen: boolean) => ({
    ...run('done', [{ ...ssh, new: true }, { ...dell, changed: true }, known]),
    trigger: 'schedule',
    schedule_id: 's1',
    baseline: true,
    new: 1,
    changed: 1,
    seen,
  });

  it('marks new and changed rows, clears the badge on opening, and adds nothing by itself', async () => {
    const r = scheduled(false);
    const server = routes('operator', {
      [`GET ${base}/runs`]: { status: 200, body: [summary(r)] },
      [`GET ${base}/runs/r1`]: { status: 200, body: r },
      [`POST ${base}/runs/r1/seen`]: { status: 204 },
    });
    const seen = vi.fn();
    window.addEventListener('lumarack:discovery-seen', seen);
    await start();
    const row = (await screen.findByRole('button', { name: '10.0.1.0/24: show results' })).closest('tr')!;
    expect(within(row).getByText('2 new or changed')).toBeInTheDocument();
    expect(within(row).getByText('Schedule')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: '10.0.1.0/24: show results' }));
    expect(await screen.findByText(/1 new and 1 changed since the schedule's last/)).toBeInTheDocument();
    await screen.findByText('New since last run');
    const results = screen.getAllByRole('table').find((t) => within(t).queryByText('10.0.1.9'))!;
    expect(within(within(results).getByText('10.0.1.9').closest('tr')!).getByText('New since last run')).toBeInTheDocument();
    expect(within(within(results).getByText('10.0.1.5').closest('tr')!).getByText('Changed since last run')).toBeInTheDocument();
    expect(within(within(results).getByText('10.0.1.7').closest('tr')!).queryByText(/since last run/)).not.toBeInTheDocument();
    await waitFor(() => expect(seen).toHaveBeenCalled());
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([`POST ${base}/runs/r1/seen`]);
    await waitFor(() => expect(within(row).queryByText('2 new or changed')).not.toBeInTheDocument());
    window.removeEventListener('lumarack:discovery-seen', seen);
  });

  it('sends no seen for a run already opened, and says when there is nothing to compare', async () => {
    const r = { ...scheduled(true), baseline: false, new: 0, changed: 0, rows: [ssh] };
    const server = routes('operator', {
      [`GET ${base}/runs`]: { status: 200, body: [summary(r)] },
      [`GET ${base}/runs/r1`]: { status: 200, body: r },
    });
    await start();
    await fireEvent.click(await screen.findByRole('button', { name: '10.0.1.0/24: show results' }));
    expect(await screen.findByText(/nothing to compare/)).toBeInTheDocument();
    expect(server.writes()).toEqual([]);
  });
});
