import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, type Reply } from '../fake-server.test-util';
import { toLocal, toUtc } from './schedule';
import Schedules from './Schedules.svelte';

const base = '/api/workspaces/w1/discovery/schedules';
const schedule = (over: Record<string, unknown> = {}) => ({
  id: 's1',
  cidr: '10.0.1.0/24',
  frequency: 'daily',
  weekday: 0,
  time: '02:30',
  paused: false,
  pause_reason: '',
  created_by: 'u1',
  created_at: '2026-12-01T10:00:00Z',
  updated_at: '2026-12-01T10:00:00Z',
  next_run_at: '2026-12-06T02:31:12Z',
  last_run_at: null,
  last_run_id: '',
  last_skip: '',
  last_skip_at: null,
  blocked: false,
  ...over,
});

async function start(isAdmin: boolean, routes: Record<string, Reply | Reply[]>, onShowRun = vi.fn()) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: admin }, ...routes });
  const api = new Api(() => {});
  await api.session();
  render(Schedules, { context: apiContext(api), props: { workspace: 'w1', admin: isAdmin, ranges: ['10.0.0.0/16'], onShowRun } });
  return server;
}

const type = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });

afterEach(() => vi.unstubAllGlobals());

describe('schedules (T9.8b)', () => {
  it('refuses a list holding something other than an address', async () => {
    await start(false, { [`GET ${base}`]: { status: 200, body: [schedule(), schedule({ id: 's4', cidr: '<b>x</b>' })] } });
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.queryByText('10.0.1.0/24')).not.toBeInTheDocument();
  });

  it('lists valid schedules and offers an operator nothing to change', async () => {
    const local = toLocal('02:30', 0)!;
    const onShowRun = vi.fn();
    await start(
      false,
      {
        [`GET ${base}`]: {
          status: 200,
          body: [
            schedule({ last_run_id: 'r9', last_skip: 'busy' }),
            schedule({ id: 's2', cidr: '10.0.2.0/24', paused: true, pause_reason: 'creator_revoked', next_run_at: null }),
            schedule({ id: 's3', cidr: '10.0.3.0/24', blocked: true, frequency: 'weekly', weekday: 1 }),
          ],
        },
      },
      onShowRun,
    );
    const first = (await screen.findByText('10.0.1.0/24')).closest('tr')!;
    expect(within(first).getByText(`Daily at ${local.time} (02:30 UTC)`)).toBeInTheDocument();
    expect(within(first).getByText(/another scan held the workspace/)).toBeInTheDocument();
    expect(within(screen.getByText('10.0.2.0/24').closest('tr')!).getByText(/creator is no longer a workspace admin/)).toBeInTheDocument();
    expect(within(screen.getByText('10.0.3.0/24').closest('tr')!).getByText(/Blocked/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^(Edit|Pause|Resume|Delete|Schedule a scan)/ })).not.toBeInTheDocument();
    await fireEvent.click(within(first).getByRole('button', { name: 'Show: the last run of 10.0.1.0/24' }));
    expect(onShowRun).toHaveBeenCalledWith('r9');
  });

  it('lets an admin add a weekly schedule, sending the UTC time and weekday', async () => {
    const server = await start(true, {
      [`GET ${base}`]: [
        { status: 200, body: [] },
        { status: 200, body: [schedule()] },
      ],
      [`POST ${base}`]: [
        { status: 400, body: { error: 'The range is not inside a range allowed for discovery.', code: 'out_of_range' } },
        { status: 201, body: schedule() },
      ],
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Schedule a scan' }));
    await type('Range to scan', '192.168.0.0/24');
    expect(screen.getByRole('button', { name: 'Add schedule' })).toBeDisabled(); // outside the allowed ranges
    await type('Range to scan', '10.0.1.0/24');
    await fireEvent.change(screen.getByLabelText('Repeat'), { target: { value: 'weekly' } });
    await fireEvent.change(screen.getByLabelText('Day'), { target: { value: '3' } });
    await type('Local time', '23:45');
    await fireEvent.click(screen.getByRole('button', { name: 'Add schedule' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('not inside a range allowed');
    await fireEvent.click(screen.getByRole('button', { name: 'Add schedule' }));
    await screen.findByText('10.0.1.0/24');
    const want = toUtc('23:45', 3)!;
    expect(server.bodyOf('POST', base)).toEqual({ cidr: '10.0.1.0/24', frequency: 'weekly', weekday: want.weekday, time: want.time });
  });

  it('lets an admin pause, resume and delete', async () => {
    vi.stubGlobal('confirm', () => true);
    const server = await start(true, {
      [`GET ${base}`]: [
        { status: 200, body: [schedule()] },
        { status: 200, body: [schedule({ paused: true, pause_reason: 'admin', next_run_at: null })] },
        { status: 200, body: [schedule()] },
        { status: 200, body: [] },
      ],
      [`POST ${base}/s1/pause`]: { status: 204 },
      [`POST ${base}/s1/resume`]: { status: 200, body: schedule() },
      [`DELETE ${base}/s1`]: { status: 204 },
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Pause: the schedule of 10.0.1.0/24' }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Resume: the schedule of 10.0.1.0/24' }));
    await screen.findByRole('button', { name: 'Pause: the schedule of 10.0.1.0/24' });
    const del = screen.getByRole('button', { name: 'Delete: the schedule of 10.0.1.0/24' });
    await waitFor(() => expect(del).toBeEnabled());
    await fireEvent.click(del);
    expect(await screen.findByText('No scan is scheduled in this workspace.')).toBeInTheDocument();
    await waitFor(() =>
      expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([
        `POST ${base}/s1/pause`,
        `POST ${base}/s1/resume`,
        `DELETE ${base}/s1`,
      ]),
    );
  });

  it('offers no new schedule past four', async () => {
    await start(true, {
      [`GET ${base}`]: { status: 200, body: ['s1', 's2', 's3', 's4'].map((id) => schedule({ id })) },
    });
    expect(await screen.findByText('A workspace holds at most 4 schedules.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Schedule a scan' })).not.toBeInTheDocument();
  });
});
