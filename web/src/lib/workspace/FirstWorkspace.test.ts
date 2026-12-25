import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import FirstWorkspace from './FirstWorkspace.svelte';

afterEach(() => vi.unstubAllGlobals());

async function start(routes: Record<string, Reply | Reply[]>, admin = true, desktop = false) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: operator }, ...routes });
  const api = new Api(() => {});
  await api.session();
  const onCreated = vi.fn();
  const membershipChanged = vi.fn();
  const context = new Map<symbol, unknown>([
    ...apiContext(api),
    ...shellContext({ logout: () => {}, instanceAdmin: () => admin, username: () => 'anna', desktop: () => desktop, membershipChanged }),
  ]);
  render(FirstWorkspace, { context, props: { onCreated } });
  return { server, onCreated, membershipChanged };
}
const list = (names: string[]): Reply => ({ status: 200, body: { workspaces: names.map((name, i) => ({ id: `w${i}`, name })) } });
const fill = async () => {
  await fireEvent.input(await screen.findByLabelText('Name'), { target: { value: ' Berlin ' } });
  await fireEvent.click(screen.getByRole('button', { name: 'Create workspace' }));
};

describe('the first workspace', () => {
  it('is made and joined in one step', async () => {
    const s = await start({
      'GET /api/admin/workspaces': list([]),
      'POST /api/admin/workspaces': { status: 201, body: { id: 'w1', name: 'Berlin' } },
      'PUT /api/admin/workspaces/w1/members/anna': { status: 204 },
    });
    await fill();
    await waitFor(() => expect(s.onCreated).toHaveBeenCalled());
    expect(s.server.bodyOf('POST', '/api/admin/workspaces')).toEqual({ name: 'Berlin' });
    expect(s.server.bodyOf('PUT', '/api/admin/workspaces/w1/members/anna')).toEqual({ role: 'admin' });
    expect(s.membershipChanged).toHaveBeenCalled();
  });

  it('says what to do when it was made but not joined', async () => {
    const s = await start({
      'GET /api/admin/workspaces': list([]),
      'POST /api/admin/workspaces': { status: 201, body: { id: 'w1', name: 'Berlin' } },
      'PUT /api/admin/workspaces/w1/members/anna': { status: 500, body: { error: 'x' } },
    });
    await fill();
    expect(await screen.findByText(/Join it under Administration/)).toBeInTheDocument();
    expect(s.onCreated).not.toHaveBeenCalled();
  });

  it('offers no new one where workspaces exist, nor to somebody who is no admin', async () => {
    await start({ 'GET /api/admin/workspaces': list(['Vienna']) });
    expect(await screen.findByRole('link', { name: 'Administration' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Name')).not.toBeInTheDocument();
  });

  it('asks a member without rights to turn to an admin', async () => {
    const s = await start({}, false);
    expect(screen.getByText(/Ask an instance admin/)).toBeInTheDocument();
    expect(s.server.calls.some((c) => c.path === '/api/admin/workspaces')).toBe(false);
  });
});
