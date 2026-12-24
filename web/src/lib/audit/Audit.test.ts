import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import Audit from './Audit.svelte';

const team = vi.hoisted(() => ({ id: '' }));
vi.mock('../team/team', async (original) => ({
  ...(await original<typeof import('../team/team')>()),
  get teamId() {
    return team.id;
  },
}));
vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

afterEach(() => {
  vi.unstubAllGlobals();
  team.id = '';
  history.replaceState(null, '', '/');
});

const bidi = String.fromCharCode(0x202e);
const event = (seq: number, extra: Record<string, unknown> = {}) => ({
  seq,
  time: '2026-12-24T10:11:12.5Z',
  user: { id: 'u2', name: 'oper' },
  workspace: { id: 'w1', name: 'Client A' },
  host: { id: 'h1', name: 'db-01' },
  target: 'host:h1',
  action: 'ssh.connect',
  result: 'success',
  details: { note: `a${bidi}b` },
  intact: true,
  ...extra,
});
const page = (events: unknown[], next = 0): Reply => ({ status: 200, body: { events, next } });
const workspaces = (role: string): Reply => ({ status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', role }] } });

async function start(routes: Record<string, Reply | Reply[]>, who: typeof admin | typeof operator, desktop = false) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: who }, ...routes });
  const api = new Api(() => {});
  await api.session();
  const shell = shellContext({ logout: () => {}, instanceAdmin: () => who.user.instanceAdmin, desktop: () => desktop });
  render(Audit, { context: new Map<symbol, unknown>([...apiContext(api), ...shell]) });
  return server;
}

const instanceRoutes = (extra: Record<string, Reply | Reply[]> = {}) => ({
  'GET /api/workspaces': workspaces('admin'),
  'GET /api/admin/workspaces': { status: 200, body: { workspaces: [{ id: 'w9', name: 'Other' }] } },
  'GET /api/admin/audit': page([event(3)]),
  ...extra,
});

const set = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
const choose = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
const applyFilters = () => fireEvent.click(screen.getByRole('button', { name: 'Apply filters' }));

describe('audit log page', () => {
  it('shows a workspace admin the events of the open workspace, with words and every detail', async () => {
    history.replaceState(null, '', '/audit?w=w1');
    await start({ 'GET /api/workspaces': workspaces('admin'), 'GET /api/workspaces/w1/audit': page([event(3, { intact: false })]) }, operator);
    const table = await screen.findByRole('table', { name: 'Audit events' });
    expect(within(table).getByText('2026-12-24 10:11:12 UTC')).toBeInTheDocument();
    expect(within(table).getByText('Connected over SSH')).toBeInTheDocument();
    expect(within(table).getByText('ssh.connect')).toBeInTheDocument();
    expect(within(table).getByText('Succeeded')).toBeInTheDocument();
    expect(within(table).getByText('Event was changed')).toBeInTheDocument();
    expect(within(table).queryByRole('columnheader', { name: 'Workspace' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Check the log' })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Workspace')).not.toBeInTheDocument();
    const details = screen.getByRole('button', { name: 'Details of event 3' });
    expect(details).toHaveAttribute('aria-expanded', 'false');
    await fireEvent.click(details);
    expect(details).toHaveAttribute('aria-expanded', 'true');
    const row = document.getElementById('event-3')!;
    expect(row.textContent).toContain('a\\u{202e}b');
    expect(row.textContent).not.toContain(bidi);
    expect(row.textContent).toContain('Does not match its own hash');
  });

  it('sends the filters, pages older with them, and exports the same', async () => {
    const q = 'user=oper&action=ssh.&host=db-01&result=failure';
    const server = await start(
      {
        'GET /api/workspaces': workspaces('admin'),
        'GET /api/workspaces/w1/audit': page([event(3)]),
        [`GET /api/workspaces/w1/audit?${q}`]: page([event(9)], 9),
        [`GET /api/workspaces/w1/audit?${q}&before=9`]: page([event(4)]),
      },
      operator,
    );
    await screen.findByRole('table');
    await set('User', ' oper ');
    await set('Action starts with', 'SSH.');
    await set('Host', 'db-01');
    await choose('Result', 'failure');
    await applyFilters();
    await fireEvent.click(await screen.findByRole('button', { name: 'Load older' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Details of event 4' })).toBeInTheDocument());
    expect(screen.getByRole('button', { name: 'Details of event 9' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Load older' })).not.toBeInTheDocument();
    expect(server.calls.at(-1)!.path).toContain('before=9');
    expect(screen.getByRole('link', { name: 'Export CSV' })).toHaveAttribute('href', `/api/workspaces/w1/audit/export?${q}&format=csv`);
    expect(screen.getByRole('link', { name: 'Export JSON' })).toHaveAttribute('href', `/api/workspaces/w1/audit/export?${q}&format=json`);
  });

  it('sends a time range as RFC 3339 and refuses one backwards', async () => {
    const from = new Date('2026-12-01T08:00').toISOString();
    const to = new Date('2026-12-02T08:00').toISOString();
    const path = `GET /api/workspaces/w1/audit?${new URLSearchParams({ from, to })}`;
    const server = await start({ 'GET /api/workspaces': workspaces('admin'), 'GET /api/workspaces/w1/audit': page([]), [path]: page([]) }, operator);
    await screen.findByText('No events match.');
    await choose('Time', 'custom');
    await set('From (your time)', '2026-12-02T08:00');
    await set('To (your time)', '2026-12-01T08:00');
    await applyFilters();
    expect(screen.getByRole('alert')).toHaveTextContent('before');
    await set('From (your time)', '2026-12-01T08:00');
    await set('To (your time)', '2026-12-02T08:00');
    await applyFilters();
    await waitFor(() => expect(`GET ${server.calls.at(-1)!.path}`).toBe(path));
  });

  it('gives an instance admin the whole log, a workspace filter, and a switch to one workspace', async () => {
    const server = await start(
      instanceRoutes({ 'GET /api/admin/audit?workspace=w9': page([]), 'GET /api/workspaces/w1/audit': page([event(1)]) }),
      admin,
    );
    const table = await screen.findByRole('table');
    expect(within(table).getByRole('columnheader', { name: 'Workspace' })).toBeInTheDocument();
    await screen.findByRole('option', { name: 'Other' });
    await choose('Workspace', 'w9');
    await applyFilters();
    await screen.findByText('No events match.');
    expect(screen.getByRole('link', { name: 'Export CSV' })).toHaveAttribute('href', '/api/admin/audit/export?workspace=w9&format=csv');
    await choose('Show', 'w1');
    await screen.findByRole('button', { name: 'Details of event 1' });
    expect(server.calls.some((c) => c.path === '/api/workspaces/w1/audit')).toBe(true);
    expect(screen.queryByRole('button', { name: 'Check the log' })).not.toBeInTheDocument();
  });

  it('gives the desktop the instance view only', async () => {
    await start(instanceRoutes(), admin, true);
    await screen.findByRole('table');
    expect(screen.queryByLabelText('Show')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Check the log' })).toBeInTheDocument();
  });

  it.each([
    [{ ok: true, events: 12, head: '12:abc' }, 'status', 'The log is intact'],
    [{ ok: false, events: 4, head: '4:abc', brokenAt: 5, reason: 'event edited' }, 'alert', 'breaks at event 5: event edited'],
  ])('says what the check found', async (body, role, text) => {
    const server = await start(instanceRoutes({ 'POST /api/admin/audit/verify': { status: 200, body } }), admin);
    await fireEvent.click(await screen.findByRole('button', { name: 'Check the log' }));
    await waitFor(() => expect(screen.getAllByRole(role).map((e) => e.textContent).join(' ')).toContain(text));
    expect(new Headers(server.writes()[0].init.headers).get('X-CSRF-Token')).toBe('csrf-admin');
  });

  it('shows the server’s message for a refused check and a busy log', async () => {
    await start(
      instanceRoutes({
        'GET /api/admin/audit': [{ status: 429, body: { error: 'The audit log is being read by others.' } }, page([event(1)])],
        'POST /api/admin/audit/verify': { status: 503, body: { error: 'The log is too long to check here.' } },
      }),
      admin,
    );
    expect(await screen.findByText('The audit log is being read by others.')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Check the log' }));
    expect(await screen.findByText('The log is too long to check here.')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('table')).toBeInTheDocument();
  });

  it('asks only for workspaces in a team window, and says when the server is too old', async () => {
    team.id = 'abcdefgh12345678';
    const server = await start(
      {
        'GET /api/session': { status: 200, body: admin },
        'GET /api/workspaces': workspaces('admin'),
        'GET /api/workspaces/w1/audit': { status: 404 },
      },
      admin,
    );
    expect(await screen.findByText(/server is too old/)).toBeInTheDocument();
    expect(server.calls.some((c) => c.path.includes('/api/admin/'))).toBe(false);
  });

  it('tells someone who is no admin that there is nothing to show', async () => {
    await start({ 'GET /api/workspaces': workspaces('operator') }, operator);
    expect(await screen.findByText('No audit log to show')).toBeInTheDocument();
  });
});
