import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import Alerts from './Alerts.svelte';
import { kinds } from './api';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), beforeNavigate: vi.fn() }));

afterEach(() => vi.unstubAllGlobals());

const base = '/api/workspaces/w1';
const workspaces = (role: string): Reply => ({ status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', role }] } });
const rules = Object.fromEntries(kinds.map((k) => [k, { on: true, level: { disk: 90, memory: 95, cpu: 95, certificate: 14 }[k as string] ?? 0 }]));
const settings = (extra: Record<string, unknown> = {}): Reply => ({
  status: 200,
  body: {
    enabled: true,
    rules,
    quietFrom: -1,
    quietTo: -1,
    zone: 'Europe/Berlin',
    owner: 'ada',
    ownerIsYou: false,
    pausedReason: 'owner',
    pausedSince: '2026-12-25T09:00:00Z',
    lastRound: '',
    targets: [{ hostId: '', folderId: 'f1', name: 'Rack 4' }],
    hosts: 12,
    limit: false,
    everySeconds: 300,
    ...extra,
  },
});
const hook = {
  id: 'c1',
  name: 'Ops',
  kind: 'slack',
  enabled: true,
  mail: { host: '', port: 0, implicit: false, username: '', from: '', to: [] },
  server: 'hooks.slack.example',
  internal: false,
  ca: '',
  hasSecret: true,
  lastOk: '',
  lastError: 'certificate',
  lastErrorAt: '2026-12-25T09:00:00Z',
};

async function start(routes: Record<string, Reply | Reply[]> = {}, role = 'admin', desktop = false) {
  const server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    'GET /api/workspaces': workspaces(role),
    [`GET ${base}/alerts`]: settings(),
    [`GET ${base}/alerts/problems`]: { status: 200, body: { problems: [] } },
    [`GET ${base}/channels`]: { status: 200, body: { channels: [hook] } },
    ...routes,
  });
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => false, desktop: () => desktop })]);
  render(Alerts, { context });
  return server;
}

describe('alerts page', () => {
  it('has nothing to change for who is no workspace admin', async () => {
    await start({}, 'operator');
    expect(await screen.findByText(/Only workspace admins set up alerts/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save alerts' })).not.toBeInTheDocument();
  });

  it('says what it does, for whom, and lets another admin take over with the same settings', async () => {
    const server = await start({ [`PUT ${base}/alerts`]: { status: 204 } });
    expect(await screen.findByText('ada')).toBeInTheDocument();
    expect(screen.getByText(/never uses sudo/)).toBeInTheDocument();
    expect(screen.queryByText(/This desktop app/)).not.toBeInTheDocument();
    expect(screen.getByText('12 hosts are checked. At most 1,000 hosts per workspace.')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Take over' }));
    await waitFor(() => expect(server.bodyOf('PUT', `${base}/alerts`)).toEqual({ enabled: true, rules, quietFrom: -1, quietTo: -1, zone: 'Europe/Berlin' }));
  });

  it('says on the desktop that it checks only while open, and saves changed limits and quiet hours', async () => {
    const server = await start({ [`PUT ${base}/alerts`]: { status: 204 } }, 'admin', true);
    await screen.findByRole('button', { name: 'Save alerts' });
    expect(screen.getByText(/This desktop app checks only while it is open/)).toBeInTheDocument();
    const save = screen.getByRole('button', { name: 'Save alerts' });
    expect(save).toBeDisabled();
    const disk = screen.getByLabelText(/^Full from/);
    await fireEvent.input(disk, { target: { value: '10' } });
    expect(screen.getByText('Enter 50 to 99.')).toBeInTheDocument();
    expect(save).toBeDisabled();
    await fireEvent.input(disk, { target: { value: '80' } });
    await fireEvent.click(screen.getByLabelText('Hold messages during quiet hours'));
    await fireEvent.click(save);
    await waitFor(() => expect(server.bodyOf('PUT', `${base}/alerts`)).toBeDefined());
    expect(server.bodyOf('PUT', `${base}/alerts`)).toMatchObject({ quietFrom: 1320, quietTo: 420, rules: { disk: { on: true, level: 80 }, reachable: { level: 0 } } });
  });

  it('removes a chosen folder', async () => {
    const server = await start({ [`POST ${base}/alerts/targets`]: { status: 204 } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Remove Rack 4' }));
    await waitFor(() => expect(server.bodyOf('POST', `${base}/alerts/targets`)).toEqual({ hosts: [], folders: ['f1'], add: false }));
  });

  it('keeps a saved secret unless one is typed, and drops a typed one after sending', async () => {
    const server = await start({ [`PUT ${base}/channels/c1`]: [{ status: 409, body: { error: 'again', code: 'needs_secret' } }] });
    expect(await screen.findByText(/certificate was not accepted/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Edit Ops' }));
    const dialog = screen.getByRole('dialog');
    const field = within(dialog).getByLabelText<HTMLInputElement>('Webhook address');
    expect(field.value).toBe('');
    expect(field).toHaveAttribute('autocomplete', 'off');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save channel' }));
    await waitFor(() => expect(server.bodyOf('PUT', `${base}/channels/c1`)?.secret).toBeNull());
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Enter the password or the address again');
    expect(within(dialog).getByRole('button', { name: 'Save channel' })).toBeDisabled();
    await fireEvent.input(field, { target: { value: 'https://hooks.slack.example/T/secret' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save channel' }));
    await waitFor(() => expect(server.writes()).toHaveLength(2));
    expect(server.bodyOf('PUT', `${base}/channels/c1`).secret).toBe('https://hooks.slack.example/T/secret');
    await waitFor(() => expect(field.value).toBe(''));
  });

  it('says in words how a test message went', async () => {
    await start({ [`POST ${base}/channels/c1/test`]: { status: 200, body: { ok: false, error: 'timeout' } } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Send test message to Ops' }));
    expect(await screen.findByText('The server took too long to answer.')).toBeInTheDocument();
  });
});
