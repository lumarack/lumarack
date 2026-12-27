import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, operator, type Reply } from '../fake-server.test-util';
import WorkspaceSettings from './WorkspaceSettings.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

const ws = '/api/workspaces/w1';
const refused: Reply = { status: 403, body: { error: 'You do not have permission to do that.' } };

function routes(role: 'admin' | 'operator', extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/session': { status: 200, body: role === 'admin' ? admin : operator },
    'GET /api/workspaces': {
      status: 200,
      body: {
        workspaces: [
          { id: 'w1', name: 'Client A', role },
          { id: 'w2', name: 'Client B', role },
        ],
      },
    },
    [`GET ${ws}/recording-policy`]: { status: 200, body: { mode: 'prod', retentionDays: 90 } },
    [`GET ${ws}/telnet-policy`]: { status: 200, body: { mode: 'off' } },
    [`GET ${ws}/server-tools-policy`]: { status: 200, body: { mode: 'off' } },
    [`GET ${ws}/bmc-actions`]: { status: 200, body: { on: false } },
    [`GET ${ws}/sudo-hosts`]: { status: 200, body: { hosts: [] } },
    ...extra,
  });
}

async function start() {
  const api = new Api(() => {});
  await api.session();
  return render(WorkspaceSettings, { context: apiContext(api) });
}

/** The section under a heading. */
const section = async (name: string) => (await screen.findByRole('heading', { name })).closest('section')!;

beforeEach(() => history.replaceState(null, '', '/workspace-settings'));
afterEach(() => {
  vi.unstubAllGlobals();
  history.replaceState(null, '', '/');
});

describe('workspace settings', () => {
  it('has the sections, each with its id', async () => {
    routes('admin');
    await start();
    for (const [name, id] of [
      ['Recording policy', 'recording'],
      ['Telnet', 'telnet'],
      ['Server tools', 'server-tools'],
      ['Sudo', 'sudo'],
      ['BMC power actions and virtual media', 'bmc'],
    ]) {
      expect((await section(name)).id).toBe(id);
    }
  });

  it('lets an admin change the recording policy and bounds the retention', async () => {
    const srv = routes('admin', { [`PUT ${ws}/recording-policy`]: { status: 200, body: { mode: 'all', retentionDays: 30 } } });
    await start();
    await fireEvent.click(await screen.findByLabelText(/All hosts/));
    const days = screen.getByLabelText('Keep recordings for (days)');
    await fireEvent.input(days, { target: { value: '0' } });
    expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
    await fireEvent.input(days, { target: { value: '30' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
    expect(await screen.findByText(/applies to terminals opened from now on/)).toBeInTheDocument();
    expect(srv.bodyOf('PUT', `${ws}/recording-policy`)).toEqual({ mode: 'all', retentionDays: 30 });
    expect((srv.writes()[0].init.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-admin');
  });

  it('shows that BMC power actions are off, and lets an admin turn them on', async () => {
    const srv = routes('admin', { [`PUT ${ws}/bmc-actions`]: { status: 200, body: { on: true } } });
    await start();
    const bmc = within(await section('BMC power actions and virtual media'));
    expect(await bmc.findByLabelText('Off')).toBeChecked();
    await fireEvent.click(bmc.getByLabelText('On'));
    await fireEvent.click(bmc.getByRole('button', { name: 'Save BMC setting' }));
    expect(await bmc.findByText(/They are on where no folder or host says otherwise/)).toBeInTheDocument();
    expect(srv.bodyOf('PUT', `${ws}/bmc-actions`)).toEqual({ on: true });
  });

  it('only tells an operator how BMC power actions are set', async () => {
    routes('operator');
    await start();
    const bmc = within(await section('BMC power actions and virtual media'));
    expect(await bmc.findByText(/They are off in this workspace/)).toBeInTheDocument();
    expect(bmc.queryByRole('button')).toBeNull();
  });

  it('lets a workspace admin turn Telnet on, and shows a refusal as text', async () => {
    const srv = routes('admin', {
      [`PUT ${ws}/telnet-policy`]: [
        { status: 403, body: { error: 'You do not have permission to do this.', code: 'forbidden' } },
        { status: 200, body: { mode: 'on' } },
      ],
    });
    await start();
    const card = await section('Telnet');
    expect(card).toHaveTextContent('Lumarack never sends a stored credential over Telnet.');
    await fireEvent.click(await within(card).findByLabelText('On'));
    await fireEvent.click(within(card).getByRole('button', { name: 'Save Telnet setting' }));
    expect(await within(card).findByRole('alert')).toHaveTextContent('You do not have permission to do this.');
    await fireEvent.click(within(card).getByRole('button', { name: 'Save Telnet setting' }));
    expect(await within(card).findByRole('status')).toHaveTextContent('Telnet is on');
    expect(srv.bodyOf('PUT', `${ws}/telnet-policy`)).toEqual({ mode: 'on' });
  });

  it('shows members the policies as text, without forms', async () => {
    const srv = routes('operator', { [`GET ${ws}/telnet-policy`]: { status: 200, body: { mode: 'on' } } });
    await start();
    expect(await screen.findByText(/Prod hosts: terminals on hosts whose environment is prod/)).toBeInTheDocument();
    expect(await screen.findByText(/Telnet is on in this workspace/)).toBeInTheDocument();
    expect(await screen.findByText(/Server tools are set to "Off"/)).toBeInTheDocument();
    expect(screen.getByText(/Only workspace admins see and change which hosts allow it/)).toBeInTheDocument();
    expect(screen.queryByRole('radio')).toBeNull();
    expect(screen.queryByRole('button')).toBeNull();
    expect(srv.calls.some((c) => c.path.includes('sudo'))).toBe(false);
  });

  it('degrades quietly when a scoped member is refused the workspace policies', async () => {
    routes('operator', {
      [`GET ${ws}/recording-policy`]: refused,
      [`GET ${ws}/telnet-policy`]: refused,
      [`GET ${ws}/bmc-actions`]: refused,
      [`GET ${ws}/server-tools-policy`]: refused,
    });
    await start();
    expect(await screen.findByText(/Recording policy applies to the whole workspace/)).toBeInTheDocument();
    expect(screen.getByText(/Telnet setting applies to the whole workspace/)).toBeInTheDocument();
    expect(await screen.findByText(/server tools setting applies to the whole workspace/)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('reads everything again for another workspace, and drops a late answer', async () => {
    const other = '/api/workspaces/w2';
    const srv = routes('admin', {
      [`GET ${other}/recording-policy`]: { status: 200, body: { mode: 'off', retentionDays: 7 } },
      [`GET ${other}/telnet-policy`]: { status: 200, body: { mode: 'on' } },
      [`GET ${other}/server-tools-policy`]: { status: 200, body: { mode: 'view' } },
      [`GET ${other}/sudo-hosts`]: { status: 200, body: { hosts: [] } },
    });
    const real = fetch;
    let release = () => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    vi.stubGlobal('fetch', async (path: string, init?: RequestInit) => {
      const res = await real(path, init);
      if (path === `${ws}/recording-policy`) await held;
      return res;
    });
    await start();
    await fireEvent.change(await screen.findByLabelText('Workspace'), { target: { value: 'w2' } });
    const days = await screen.findByLabelText<HTMLInputElement>('Keep recordings for (days)');
    expect(days.value).toBe('7');
    release();
    await new Promise((r) => setTimeout(r, 20));
    expect(days.value).toBe('7');
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>('View only').checked).toBe(true));
    expect(srv.calls.some((c) => c.path === `${other}/sudo-hosts`)).toBe(true);
  });

  it('shows and focuses the section the address names', async () => {
    history.replaceState(null, '', '/workspace-settings?w=w1#sudo');
    routes('admin');
    await start();
    const sudo = await section('Sudo');
    await waitFor(() => expect(sudo).toHaveFocus());
  });
});
