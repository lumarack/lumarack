import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import Recordings from './Recordings.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

const team = vi.hoisted(() => ({ id: '' }));
vi.mock('../team/team', async (original) => ({
  ...(await original<typeof import('../team/team')>()),
  get teamId() {
    return team.id;
  },
}));

/** xterm needs WebGL; the player drives a stand-in that records writes. */
const xt = vi.hoisted(() => ({ written: [] as string[], resized: [] as [number, number][] }));
vi.mock('../terminal/xterm', () => ({
  webglSupported: () => true,
  createPlayer: async () => ({
    write: (d: string) => xt.written.push(d),
    reset: () => (xt.written.length = 0),
    resize: (c: number, r: number) => xt.resized.push([c, r]),
    dispose: () => {},
    setHighlightRules: () => {},
  }),
}));

const ws = '/api/workspaces/w1';
const id = '0193b3c4-0000-7000-8000-000000000001';
const hostile = '<img src=x onerror=alert(1)>';
const rec = {
  id,
  userId: 'u2',
  username: 'oper',
  hostId: 'h1',
  hostName: hostile,
  environment: 'prod',
  endpointId: 'e1',
  connection: 'c1',
  startedAt: '2026-12-06T10:00:00Z',
  endedAt: '2026-12-06T10:01:05Z',
  status: 'complete',
  endReason: 'remote_exit',
  sizeBytes: 2048,
};
const castText = [
  '{"version":2,"width":80,"height":24,"timestamp":1,"env":{"TERM":"xterm-256color"}}',
  `[0.1, "o", "${hostile.replace(/"/g, '\\"')}"]`,
  '[0.2, "r", "100x30"]',
  '',
].join('\n');

function routes(role: 'admin' | 'operator', extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/session': { status: 200, body: role === 'admin' ? admin : operator },
    'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', role }] } },
    [`GET ${ws}/recording-policy`]: { status: 200, body: { mode: 'prod', retentionDays: 90 } },
    [`GET ${ws}/recordings`]: { status: 200, body: [rec, { id: 'bad id', status: 'complete' }] },
    [`GET ${ws}/recordings/${id}/cast`]: { status: 200, text: castText, headers: { 'Content-Type': 'application/x-asciicast' } },
    [`GET ${ws}/server-tools-policy`]: { status: 200, body: { mode: 'off' } },
    ...extra,
  });
}

async function start(instanceAdmin = false) {
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => instanceAdmin })]);
  return render(Recordings, { context });
}

beforeEach(() => {
  history.replaceState(null, '', '/recordings');
  xt.written.length = 0;
  xt.resized.length = 0;
});
afterEach(() => {
  vi.unstubAllGlobals();
  team.id = '';
});

describe('recordings', () => {
  it('shows an operator the policy as text and their recordings, with hostile names as text', async () => {
    routes('operator');
    await start();
    expect(await screen.findByText(/Prod hosts: terminals on hosts whose environment is prod/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save policy' })).not.toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Your recordings' })).toBeInTheDocument();
    const rows = await screen.findAllByRole('row');
    expect(rows).toHaveLength(2); // header and the one valid recording
    expect(within(rows[1]).getByText(hostile)).toBeInTheDocument();
    expect(document.querySelector('img')).toBeNull();
    expect(within(rows[1]).getByText('1:05')).toBeInTheDocument();
    const dl = within(rows[1]).getByRole('link', { name: /Download recording/ });
    expect(dl).toHaveAttribute('href', `${ws}/recordings/${id}/cast?download=1`);
    expect(dl).toHaveAttribute('download');
  });

  it('plays a recording into the read-only terminal, never into the page', async () => {
    const srv = routes('operator');
    await start();
    await fireEvent.click(await screen.findByRole('button', { name: /Play recording/ }));
    expect(srv.calls.some((c) => c.path === `${ws}/recordings/${id}/cast`)).toBe(true);
    const playButton = await screen.findByRole('button', { name: 'Play' });
    await waitFor(() => expect(playButton).not.toBeDisabled());
    await fireEvent.click(playButton);
    await waitFor(() => expect(xt.written.join('')).toBe(hostile));
    await waitFor(() => expect(xt.resized).toContainEqual([100, 30]));
    expect(document.querySelector('img')).toBeNull();
    expect(screen.getByRole('slider', { name: 'Position in the recording' })).toBeInTheDocument();
  });

  it('shows a refused or unplayable recording as an error', async () => {
    routes('operator', {
      [`GET ${ws}/recordings/${id}/cast`]: [
        { status: 422, body: { error: 'The recording failed its integrity check.' } },
        { status: 200, text: 'not a cast' },
      ],
    });
    await start();
    await fireEvent.click(await screen.findByRole('button', { name: /Play recording/ }));
    expect(await screen.findByText('The recording failed its integrity check.')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: /Play recording/ }));
    expect(await screen.findByText(/not a terminal recording this app can play/)).toBeInTheDocument();
    expect(xt.written).toHaveLength(0);
  });

  it('lets an admin change the policy and bounds the retention', async () => {
    const srv = routes('admin', { [`PUT ${ws}/recording-policy`]: { status: 200, body: { mode: 'all', retentionDays: 30 } } });
    await start();
    expect(await screen.findByRole('heading', { name: 'All recordings' })).toBeInTheDocument();
    await fireEvent.click(await screen.findByLabelText(/All hosts/));
    const days = screen.getByLabelText('Keep recordings for (days)');
    await fireEvent.input(days, { target: { value: '0' } });
    expect(screen.getByRole('button', { name: 'Save policy' })).toBeDisabled();
    await fireEvent.input(days, { target: { value: '30' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save policy' }));
    expect(await screen.findByText(/applies to terminals opened from now on/)).toBeInTheDocument();
    expect(srv.bodyOf('PUT', `${ws}/recording-policy`)).toEqual({ mode: 'all', retentionDays: 30 });
    const put = srv.writes()[0];
    expect((put.init.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-admin');
  });
});

describe('Telnet policy (T9.7)', () => {
  it('lets a workspace admin turn Telnet on, and shows a refusal as text', async () => {
    const server = routes('admin', {
      [`GET ${ws}/telnet-policy`]: { status: 200, body: { mode: 'off' } },
      [`PUT ${ws}/telnet-policy`]: [
        { status: 403, body: { error: 'You do not have permission to do this.', code: 'forbidden' } },
        { status: 200, body: { mode: 'on' } },
      ],
    });
    await start();
    const card = (await screen.findByRole('heading', { name: 'Telnet' })).closest('section')!;
    expect(card).toHaveTextContent('Lumarack never sends a stored credential over Telnet.');
    await fireEvent.click(await within(card).findByLabelText('On'));
    await fireEvent.click(within(card).getByRole('button', { name: 'Save Telnet setting' }));
    expect(await within(card).findByRole('alert')).toHaveTextContent('You do not have permission to do this.');
    await fireEvent.click(within(card).getByRole('button', { name: 'Save Telnet setting' }));
    expect(await within(card).findByRole('status')).toHaveTextContent('Telnet is on');
    expect(server.bodyOf('PUT', `${ws}/telnet-policy`)).toEqual({ mode: 'on' });
  });

  it('shows the policy read-only to members', async () => {
    routes('operator', { [`GET ${ws}/telnet-policy`]: { status: 200, body: { mode: 'on' } } });
    await start();
    const card = (await screen.findByRole('heading', { name: 'Telnet' })).closest('section')!;
    expect(await within(card).findByText(/Telnet is on in this workspace/)).toBeInTheDocument();
    expect(within(card).queryByRole('button')).toBeNull();
  });

  it('degrades quietly when a scoped member is refused the workspace policies', async () => {
    routes('operator', {
      [`GET ${ws}/recording-policy`]: { status: 403, body: { error: 'You do not have permission to do that.' } },
      [`GET ${ws}/telnet-policy`]: { status: 403, body: { error: 'You do not have permission to do that.' } },
    });
    await start();
    expect(await screen.findByText(/Recording policy applies to the whole workspace/)).toBeInTheDocument();
    expect(screen.getByText(/Telnet setting applies to the whole workspace/)).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });
});

describe('text download and folder (R0.15)', () => {
  const folder = '/api/recordings/folder';
  const open = '/api/desktop/recordings/open';

  it('offers the text download and explains what is recorded; others get no folder', async () => {
    const srv = routes('operator');
    await start();
    const link = await screen.findByRole('link', { name: /Download as text/ });
    expect(link).toHaveAttribute('href', `${ws}/recordings/${id}/cast?download=text`);
    expect(screen.getByText(/what appears on the screen, not the keys pressed/)).toBeInTheDocument();
    expect(screen.getByText(/Passwords typed at a hidden prompt are not/)).toBeInTheDocument();
    expect(screen.getByText('Recordings are stored encrypted on the server.')).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent('never what is typed');
    expect(srv.calls.some((c) => c.path === folder)).toBe(false);
  });

  it('shows an instance admin the folder, and opens it where the server can', async () => {
    const srv = routes('admin', {
      [`GET ${folder}`]: { status: 200, body: { path: '/data/recordings', canOpen: true } },
      [`POST ${open}`]: [{ status: 204 }, { status: 502, body: { error: 'The folder could not be opened.' } }],
    });
    await start(true);
    expect(await screen.findByText('/data/recordings')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Open folder' }));
    await waitFor(() => expect(srv.bodyOf('POST', open)).toEqual({}));
    await fireEvent.click(screen.getByRole('button', { name: 'Open folder' }));
    expect(await screen.findByText('The folder could not be opened.')).toHaveAttribute('role', 'alert');
  });

  it('has no button where the folder cannot be opened', async () => {
    routes('admin', { [`GET ${folder}`]: { status: 200, body: { path: '/data/recordings', canOpen: false } } });
    await start(true);
    await screen.findByText('/data/recordings');
    expect(screen.queryByRole('button', { name: 'Open folder' })).toBeNull();
  });

  it('never asks for the folder in a team window', async () => {
    team.id = 'abcdefgh12345678';
    const srv = routes('admin');
    await start(true);
    await screen.findByText('Recordings are stored encrypted on the server.');
    expect(srv.calls.some((c) => c.path.includes('recordings/folder'))).toBe(false);
  });
});
