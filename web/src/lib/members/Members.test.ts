import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import Members from './Members.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

const base = '/api/workspaces/w1/members';
const list = (opsFleet: boolean): Reply => ({
  status: 200,
  body: {
    members: [
      { userId: 'u1', username: 'root-admin', role: 'admin', fleet: false },
      { userId: 'u2', username: 'oper', role: 'operator', fleet: opsFleet },
      { userId: 'u3', username: 'watcher', role: 'viewer', fleet: false },
    ],
  },
});

function routes(extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/session': { status: 200, body: admin },
    'GET /api/workspaces': {
      status: 200,
      body: {
        workspaces: [
          { id: 'w1', name: 'Client A', role: 'admin', runFleet: true },
          { id: 'w2', name: 'Client B', role: 'operator' },
        ],
      },
    },
    [`GET ${base}`]: list(false),
    ...extra,
  });
}

async function start(desktop = false) {
  const api = new Api(() => {});
  await api.session();
  const context = new Map<unknown, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => true, desktop: () => desktop })]);
  return render(Members, { context });
}

beforeEach(() => history.replaceState(null, '', '/members'));
afterEach(() => vi.unstubAllGlobals());

describe('members', () => {
  it('offers the fleet grant for operators only and sends it on the membership route', async () => {
    const server = routes({
      [`GET ${base}`]: [list(false), list(true)],
      [`PUT ${base}/oper`]: { status: 204 },
    });
    await start();
    const box = await screen.findByRole('checkbox', { name: 'Let oper run commands on many hosts' });
    expect(screen.getAllByRole('checkbox')).toHaveLength(1);
    expect(screen.getByText('By role')).toBeInTheDocument();
    expect(screen.getByText('Never for viewers')).toBeInTheDocument();
    // Only workspaces the caller administers are offered.
    expect(screen.queryByRole('option', { name: 'Client B' })).not.toBeInTheDocument();

    await fireEvent.click(box);
    await waitFor(() => expect(server.bodyOf('PUT', `${base}/oper`)).toEqual({ role: 'operator', fleet: true }));
    const put = server.calls.find((c) => c.method === 'PUT')!;
    expect(new Headers(put.init.headers).get('X-CSRF-Token')).toBe('csrf-admin');
    expect(await screen.findByRole('checkbox', { name: 'Let oper run commands on many hosts' })).toBeChecked();
  });

  it('changes a role without a fleet field, and removes a member after a confirmation', async () => {
    const server = routes({
      [`PUT ${base}/watcher`]: { status: 204 },
      [`DELETE ${base}/watcher`]: { status: 204 },
    });
    await start();
    await fireEvent.change(await screen.findByLabelText('Role of watcher'), { target: { value: 'admin' } });
    await waitFor(() => expect(server.bodyOf('PUT', `${base}/watcher`)).toEqual({ role: 'admin' }));

    await fireEvent.click(screen.getByRole('button', { name: 'Remove watcher' }));
    const dialog = screen.getByRole('dialog');
    expect(server.calls.some((c) => c.method === 'DELETE')).toBe(false);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove' }));
    await waitFor(() => expect(server.calls.some((c) => c.method === 'DELETE' && c.path === `${base}/watcher`)).toBe(true));
  });

  it('shows a refusal and the server state again', async () => {
    routes({ [`PUT ${base}/watcher`]: { status: 400, body: { error: 'The role must be admin, operator or viewer.' } } });
    await start();
    const role = (await screen.findByLabelText('Role of watcher')) as HTMLSelectElement;
    await fireEvent.change(role, { target: { value: 'operator' } });
    expect(await screen.findByText('The role must be admin, operator or viewer.')).toBeInTheDocument();
    await waitFor(() => expect((screen.getByLabelText('Role of watcher') as HTMLSelectElement).value).toBe('viewer'));
  });

  it('refuses a change made on a stale role, and an add that names an existing member (review L2, L3)', async () => {
    const promoted: Reply = {
      status: 200,
      body: { members: [{ userId: 'u2', username: 'oper', role: 'admin', fleet: false }, { userId: 'u3', username: 'watcher', role: 'viewer', fleet: false }] },
    };
    const server = routes({ [`GET ${base}`]: [list(false), promoted] });
    await start();
    await fireEvent.click(await screen.findByRole('checkbox', { name: 'Let oper run commands on many hosts' }));
    expect(await screen.findByText("oper's role changed meanwhile. Check it and try again.")).toBeInTheDocument();
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText('Username to add'), { target: { value: 'watcher' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Add member' }));
    expect(await screen.findByText('watcher is already a member; change their role in the list.')).toBeInTheDocument();
    expect(server.writes()).toHaveLength(0);
  });

  it('adds a member by username', async () => {
    const server = routes({ [`PUT ${base}/new%20user`]: { status: 204 } });
    await start();
    await fireEvent.input(await screen.findByLabelText('Username to add'), { target: { value: 'new user' } });
    await fireEvent.change(screen.getByLabelText('Role'), { target: { value: 'operator' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Add member' }));
    await waitFor(() => expect(server.bodyOf('PUT', `${base}/new%20user`)).toEqual({ role: 'operator' }));
  });

  it('marks single sign-on members and warns after adding one (review M3)', async () => {
    const withSso = (extra: object[]): Reply => ({
      status: 200,
      body: { members: [{ userId: 'u1', username: 'root-admin', role: 'admin', fleet: false }, ...extra] },
    });
    const sso = { userId: 'u9', username: 'alice', role: 'viewer', fleet: false, provider: 'corp' };
    routes({ [`GET ${base}`]: [withSso([]), withSso([]), withSso([sso])], [`PUT ${base}/alice`]: { status: 204 } });
    await start();
    await screen.findByText('root-admin');
    expect(screen.queryByText(/single sign-on/)).toBeNull();
    await fireEvent.input(screen.getByLabelText('Username to add'), { target: { value: 'alice' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Add member' }));
    expect(await screen.findByText('corp', { selector: 'span.mono-small' })).toBeInTheDocument();
    expect(await screen.findByRole('status')).toHaveTextContent('alice is a single sign-on account (provider corp)');
  });

  it('is hidden on desktop and reads nothing', async () => {
    const server = routes();
    await start(true);
    expect(screen.getByText(/one local user, who is admin of every workspace/)).toBeInTheDocument();
    expect(server.calls.some((c) => c.path.includes('/members'))).toBe(false);
  });

  it('shows usernames as text', async () => {
    const hostile = '<img src=x onerror=alert(1)>';
    routes({ [`GET ${base}`]: { status: 200, body: { members: [{ userId: 'u9', username: hostile, role: 'viewer', fleet: false }] } } });
    const { container } = await start();
    expect(await screen.findByText(hostile)).toBeInTheDocument();
    expect(container.querySelector('img')).toBeNull();
  });
});
