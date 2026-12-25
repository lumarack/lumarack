import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import ScheduleDialog from './ScheduleDialog.svelte';
import Schedules from './Schedules.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), goto: vi.fn() }));

afterEach(() => vi.unstubAllGlobals());

const base = '/api/workspaces/w1';
const explained: Reply = { status: 200, body: { words: 'Every day at 04:00', next: ['2026-12-26T04:00:00+01:00'] } };
const schedule = (extra: Record<string, unknown> = {}) => ({
  id: 's1',
  name: 'Nightly',
  owner: 'oper',
  mine: true,
  kind: 'command',
  command: '',
  params: {},
  runbookId: '',
  runbookName: '',
  revision: 0,
  prod: true,
  destructive: false,
  cron: '0 4 * * *',
  words: 'Every day at 04:00',
  zone: 'UTC',
  notify: true,
  state: 'stopped',
  reason: 'changed',
  next: '',
  hosts: [{ id: 'h1', name: 'db-01', endpointId: 'e1', address: '10.0.0.1', port: 22 }],
  last: { at: '2026-12-25T04:00:00Z', result: 'missed', runId: '', hosts: 0, bad: 0 },
  ...extra,
});
const preview = { previewId: 'p'.repeat(24), hosts: [{ hostId: 'h1', hostName: 'db-01', address: '10.0.0.1', port: 22 }], prod: true, destructive: false };

async function context(routes: Record<string, Reply | Reply[]>) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: operator }, [`POST ${base}/schedules/explain`]: explained, ...routes });
  const api = new Api(() => {});
  await api.session();
  return { server, context: apiContext(api) };
}

async function dialog(routes: Record<string, Reply | Reply[]>, admin = false) {
  const c = await context(routes);
  const used = vi.fn();
  const saved = vi.fn();
  render(ScheduleDialog, { context: c.context, props: { workspace: 'w1', preview, command: 'uptime', admin, onUsed: used, onSaved: saved, onClose: vi.fn() } });
  return { ...c, used, saved };
}

const create = () => screen.getByRole('button', { name: 'Create schedule' });
const fill = async () => {
  await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Nightly' } });
  await fireEvent.input(screen.getByLabelText('Type prod to confirm'), { target: { value: 'prod' } });
};

describe('the schedule dialog', () => {
  it('asks to type prod and sends the preview with the time', async () => {
    const d = await dialog({
      [`GET ${base}/schedule-hosts`]: { status: 200, body: { hosts: [{ id: 'h1', name: 'db-01' }] } },
      [`POST ${base}/schedules`]: { status: 200, body: schedule({ state: 'active', reason: '' }) },
    });
    expect(screen.getByText(/stops when you lose them/)).toBeInTheDocument();
    expect(screen.getByText(/It has no sudo password/)).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Nightly' } });
    expect(create()).toBeDisabled();
    await fireEvent.input(screen.getByLabelText('Type prod to confirm'), { target: { value: 'Prod' } });
    expect(create()).toBeDisabled();
    await fill();
    await fireEvent.change(screen.getByLabelText('When'), { target: { value: 'weekdays' } });
    expect(await screen.findByText('2026-12-26 04:00')).toBeInTheDocument();
    await fireEvent.click(create());
    await waitFor(() => expect(d.saved).toHaveBeenCalled());
    expect(d.used).toHaveBeenCalled();
    expect(d.server.bodyOf('POST', `${base}/schedules`)).toMatchObject({
      previewId: preview.previewId,
      name: 'Nightly',
      cron: '0 4 * * 1,2,3,4,5',
      notify: true,
      confirm: { environment: 'prod', destructive: false },
    });
  });

  it('lists a host that is not allowed before the preview is used, and lets an admin allow it', async () => {
    const d = await dialog(
      {
        [`GET ${base}/schedule-hosts`]: [{ status: 200, body: { hosts: [] } }, { status: 200, body: { hosts: [{ id: 'h1', name: 'db-01' }] } }],
        [`POST ${base}/schedule-hosts`]: { status: 204 },
      },
      true,
    );
    const hosts = await screen.findByRole('list', { name: 'Hosts not allowed' });
    expect(hosts).toHaveTextContent('db-01');
    await fill();
    expect(create()).toBeDisabled();
    await fireEvent.click(screen.getByRole('button', { name: 'Allow schedules on this host' }));
    await waitFor(() => expect(create()).toBeEnabled());
    expect(d.server.bodyOf('POST', `${base}/schedule-hosts`)).toEqual({ hosts: ['h1'], allow: true });
  });

  it('sends a date and time for one that runs once, and keeps the preview when the time is over', async () => {
    const past = { status: 400, body: { error: 'This time is over. Give a later one.', code: 'past' } };
    const d = await dialog({
      [`GET ${base}/schedule-hosts`]: { status: 200, body: { hosts: [{ id: 'h1', name: 'db-01' }] } },
      [`POST ${base}/schedules`]: [past, { status: 200, body: schedule({ state: 'active', reason: '', cron: '', once: '2027-01-02T04:30' }) }],
    });
    await fill();
    await fireEvent.change(screen.getByLabelText('When'), { target: { value: 'once' } });
    await fireEvent.input(screen.getByLabelText('Date'), { target: { value: '2027-01-02' } });
    await fireEvent.input(screen.getByLabelText('Time'), { target: { value: '04:30' } });
    expect(screen.getByText(/shown as missed/)).toBeInTheDocument();
    await waitFor(() => expect(d.server.bodyOf('POST', `${base}/schedules/explain`)).toMatchObject({ cron: '', once: '2027-01-02T04:30' }));
    await waitFor(() => expect(create()).toBeEnabled());
    await fireEvent.click(create());
    expect(await screen.findByText('This time is over. Give a later one.')).toBeInTheDocument();
    expect(d.used).not.toHaveBeenCalled();
    await fireEvent.click(create());
    await waitFor(() => expect(d.saved).toHaveBeenCalled());
    expect(d.server.bodyOf('POST', `${base}/schedules`)).toMatchObject({ cron: '', once: '2027-01-02T04:30' });
  });

  it('says after a refusal to preview again', async () => {
    const d = await dialog({
      [`GET ${base}/schedule-hosts`]: { status: 403, body: { error: 'no' } },
      [`POST ${base}/schedules`]: { status: 409, body: { error: 'x', code: 'host_not_allowed', hosts: ['db-01'] } },
    });
    await fill();
    await fireEvent.click(create());
    expect(await screen.findByRole('list', { name: 'Hosts not allowed' })).toHaveTextContent('db-01');
    expect(screen.getByText(/preview again/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Allow schedules/ })).not.toBeInTheDocument();
    expect(create()).toBeDisabled();
    expect(d.used).toHaveBeenCalled();
  });
});

describe('schedules page', () => {
  async function page(role: string, s: Record<string, unknown>, routes: Record<string, Reply | Reply[]> = {}) {
    const c = await context({
      'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', role, runFleet: true }] } },
      [`GET ${base}/schedules`]: { status: 200, body: { schedules: [schedule(s)] } },
      [`GET ${base}/schedules/s1`]: { status: 200, body: { schedule: schedule({ command: 'uptime', ...s }), history: [] } },
      [`GET ${base}/schedule-hosts`]: { status: 200, body: { hosts: [] } },
      ...routes,
    });
    render(Schedules, { context: c.context });
    await fireEvent.click(await screen.findByRole('button', { name: 'Nightly' }));
    await screen.findByRole('heading', { name: 'Nightly' });
    return c.server;
  }

  it('says why a schedule stopped and offers only to preview it again', async () => {
    await page('operator', {});
    expect(screen.getAllByText(/Stopped, because its hosts, their addresses/)).not.toHaveLength(0);
    expect(screen.getByText(/Did not run: Lumarack was closed/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Preview again' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Resume' })).not.toBeInTheDocument();
    expect(screen.queryByText('Hosts where schedules may run')).not.toBeInTheDocument();
  });

  it('shows a missed one with a new time and run now, and one that ran as done', async () => {
    const once = { cron: '', once: '2026-12-25T04:00', words: 'Once, on 2026-12-25 at 04:00', state: 'paused' };
    await page('operator', { ...once, reason: 'missed' });
    expect(screen.getAllByText('Missed')).not.toHaveLength(0);
    expect(screen.getAllByText(/It did not run, because Lumarack was closed/)).not.toHaveLength(0);
    expect(screen.getByRole('button', { name: 'Run now' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'New time' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Resume' })).not.toBeInTheDocument();
    cleanup();
    await page('operator', { ...once, reason: 'done' });
    expect(screen.getAllByText('Done')).not.toHaveLength(0);
    expect(screen.getByText(/It ran once and does not run again by itself/)).toBeInTheDocument();
  });

  it('asks to type prod before a prod schedule is resumed', async () => {
    const server = await page('operator', { state: 'paused', reason: '' }, { [`POST ${base}/schedules/s1/resume`]: { status: 204 } });
    await fireEvent.click(screen.getByRole('button', { name: 'Resume' }));
    const dialog = screen.getByRole('dialog');
    const go = within(dialog).getByRole('button', { name: 'Resume schedule' });
    expect(go).toBeDisabled();
    await fireEvent.input(within(dialog).getByLabelText('Type prod to confirm'), { target: { value: 'prod' } });
    await fireEvent.click(go);
    await waitFor(() => expect(server.bodyOf('POST', `${base}/schedules/s1/resume`)).toEqual({ confirm: { environment: 'prod', destructive: false } }));
  });

  it('gives an admin of another’s schedule pause and delete, and the allowed hosts', async () => {
    await page('admin', { mine: false, state: 'active', reason: '', next: '2026-12-26T04:00:00Z' });
    expect(screen.getByRole('button', { name: 'Pause' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Run now' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Edit' })).not.toBeInTheDocument();
    expect(await screen.findByText('No host is allowed yet.')).toBeInTheDocument();
  });
});
