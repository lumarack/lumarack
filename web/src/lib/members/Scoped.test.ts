import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import { removeGrant, setGrant, setMember } from './api';
import Members from './Members.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

const base = '/api/workspaces/w1/members';
const grantsPath = `${base}/scoped/grants`;
const list = (grants: unknown[] = [{ folderId: 'f1', role: 'operator', fleet: true }]): Reply => ({
  status: 200,
  body: {
    members: [
      { userId: 'u2', username: 'oper', role: 'operator', fleet: false },
      { userId: 'u3', username: 'scoped', role: 'none', fleet: false, scope: 'folders' },
    ],
    grants: { u3: grants },
  },
});
const folders: Reply = {
  status: 200,
  body: {
    folders: [
      { id: 'f1', parentId: null, name: 'DC1', sortOrder: 0 },
      { id: 'f2', parentId: 'f1', name: 'Rack 4', sortOrder: 0 },
      { id: 'f3', parentId: null, name: 'DC2', sortOrder: 1 },
    ],
  },
};

function routes(extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/session': { status: 200, body: admin },
    'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', role: 'admin', runFleet: true }] } },
    [`GET ${base}`]: list(),
    'GET /api/workspaces/w1/folders': folders,
    ...extra,
  });
}

async function start() {
  const api = new Api(() => {});
  await api.session();
  const context = new Map<unknown, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => true, desktop: () => false })]);
  return render(Members, { context });
}

beforeEach(() => history.replaceState(null, '', '/members'));
afterEach(() => vi.unstubAllGlobals());

describe('members api, scoped', () => {
  it('sends scope and fleet by the omission rules, and encodes the grant path', async () => {
    const server = fakeServer({
      [`PUT ${base}/a%20b`]: { status: 204 },
      [`PUT ${base}/a%20b/grants/f%2F1`]: { status: 204 },
      [`DELETE ${base}/a%20b/grants/f%2F1`]: { status: 204 },
    });
    const api = new Api(() => {});
    await setMember(api, 'w1', 'a b', 'none', true, 'folders');
    expect(server.bodyOf('PUT', `${base}/a%20b`)).toEqual({ role: 'none', scope: 'folders' });
    await setMember(api, 'w1', 'a b', 'operator', true, 'workspace');
    expect(server.bodyOf('PUT', `${base}/a%20b`)).toEqual({ role: 'operator', fleet: true, scope: 'workspace' });
    await setGrant(api, 'w1', 'a b', 'f/1', 'viewer', true);
    expect(server.bodyOf('PUT', `${base}/a%20b/grants/f%2F1`)).toEqual({ role: 'viewer', fleet: false });
    await setGrant(api, 'w1', 'a b', 'f/1', 'operator', true);
    expect(server.bodyOf('PUT', `${base}/a%20b/grants/f%2F1`)).toEqual({ role: 'operator', fleet: true });
    await removeGrant(api, 'w1', 'a b', 'f/1');
    expect(server.calls.at(-1)).toMatchObject({ method: 'DELETE', path: `${base}/a%20b/grants/f%2F1` });
  });
});

describe('members, folder scope', () => {
  it('adds a folders-only member without fleet, with the scope explained', async () => {
    const server = routes({ [`PUT ${base}/newbie`]: { status: 204 } });
    await start();
    await fireEvent.input(await screen.findByLabelText('Username to add'), { target: { value: 'newbie' } });
    await fireEvent.click(screen.getByRole('radio', { name: 'Folders only' }));
    expect(screen.getByText(/reaches only the folders you grant/)).toBeInTheDocument();
    await fireEvent.change(screen.getByLabelText('Base access'), { target: { value: 'viewer' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Add member' }));
    await waitFor(() => expect(server.bodyOf('PUT', `${base}/newbie`)).toEqual({ role: 'viewer', scope: 'folders' }));
  });

  it('warns that a role is replaced when a workspace member becomes folders-only', async () => {
    const server = routes({ [`PUT ${base}/oper`]: { status: 204 } });
    await start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Access of oper' }));
    const dialog = screen.getByRole('dialog');
    await fireEvent.click(within(dialog).getByRole('radio', { name: 'Folders only' }));
    expect(within(dialog).getByText(/current role \(Operator\) is replaced/)).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(server.bodyOf('PUT', `${base}/oper`)).toEqual({ role: 'none', scope: 'folders' }));
  });

  it('warns before removing grants and saves only after the confirming click', async () => {
    const server = routes({ [`PUT ${base}/scoped`]: { status: 204 } });
    await start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Access of scoped' }));
    const dialog = screen.getByRole('dialog');
    await fireEvent.click(within(dialog).getByRole('radio', { name: 'Workspace-wide' }));
    expect(within(dialog).getByText(/removes their 1 folder grant\./)).toBeInTheDocument();
    expect(server.writes()).toHaveLength(0);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove grants and save' }));
    await waitFor(() => expect(server.bodyOf('PUT', `${base}/scoped`)).toEqual({ role: 'viewer', scope: 'workspace' }));
  });

  it('lists grants by folder path, shows the fleet tick for operators only, and changes and removes', async () => {
    const server = routes({
      [`GET ${base}`]: list([
        { folderId: 'f2', role: 'operator', fleet: false },
        { folderId: 'f3', role: 'viewer', fleet: false },
      ]),
      [`PUT ${grantsPath}/f2`]: { status: 204 },
      [`PUT ${grantsPath}/f3`]: { status: 204 },
      [`DELETE ${grantsPath}/f3`]: { status: 204 },
    });
    await start();
    expect(await screen.findByText('DC1 / Rack 4')).toBeInTheDocument();
    expect(screen.queryByText('f2')).not.toBeInTheDocument();
    // One tick: the operator grant. The viewer grant has none.
    const ticks = screen.getAllByRole('checkbox', { name: /Run commands/ });
    expect(ticks.filter((t) => t.closest('li'))).toHaveLength(1);
    await fireEvent.click(ticks[0]);
    await waitFor(() => expect(server.bodyOf('PUT', `${grantsPath}/f2`)).toEqual({ role: 'operator', fleet: true }));
    await waitFor(() => expect(screen.getByLabelText('Role of scoped in DC2')).toBeEnabled());
    await fireEvent.change(screen.getByLabelText('Role of scoped in DC2'), { target: { value: 'operator' } });
    await waitFor(() => expect(server.bodyOf('PUT', `${grantsPath}/f3`)).toEqual({ role: 'operator', fleet: false }));
    // Enabled again means that the change is saved and the list was read again.
    await waitFor(() => expect(screen.getByRole('button', { name: 'Remove grant for DC2' })).toBeEnabled());
    await fireEvent.click(screen.getByRole('button', { name: 'Remove grant for DC2' }));
    await waitFor(() => expect(server.calls.some((c) => c.method === 'DELETE' && c.path === `${grantsPath}/f3`)).toBe(true), { timeout: 5000 });
  }, 15000);

  it('keeps the controls off after a change until the list was read again, which rebuilds them', async () => {
    let answer = () => {};
    const held = new Promise<void>((done) => (answer = done));
    const grants = [{ folderId: 'f2', role: 'operator', fleet: false }];
    const server = routes({ [`GET ${base}`]: [list(grants), { ...list(grants), after: held }], [`PUT ${grantsPath}/f2`]: { status: 204 } });
    await start();
    await fireEvent.click((await screen.findAllByRole('checkbox', { name: /for scoped/ }))[0]);
    await waitFor(() => expect(server.calls.filter((c) => c.method === 'GET' && c.path === base)).toHaveLength(2));
    expect(screen.getByRole('button', { name: /^Remove grant for/ })).toBeDisabled();
    answer();
    await waitFor(() => expect(screen.getByRole('button', { name: /^Remove grant for/ })).toBeEnabled());
  });

  it('leaves granted folders out of the picker and adds a grant', async () => {
    const server = routes({ [`PUT ${grantsPath}/f3`]: { status: 204 } });
    await start();
    const picker = await screen.findByLabelText('Folder for scoped');
    await waitFor(() => expect(within(picker).getAllByRole('option').map((o) => o.textContent)).toEqual(['Choose a folder', 'DC1 / Rack 4', 'DC2']));
    await fireEvent.change(picker, { target: { value: 'f3' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Add grant' }));
    await waitFor(() => expect(server.bodyOf('PUT', `${grantsPath}/f3`)).toEqual({ role: 'viewer', fleet: false }));
  });

  it('shows the server text for a 409, and a clear message when it sent none', async () => {
    const server = routes({ [`PUT ${grantsPath}/f3`]: [{ status: 409, body: { error: 'This member is workspace-wide.' } }, { status: 409 }] });
    await start();
    const picker = await screen.findByLabelText('Folder for scoped');
    await within(picker).findByRole('option', { name: 'DC2' });
    await fireEvent.change(picker, { target: { value: 'f3' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Add grant' }));
    expect(await screen.findByText('This member is workspace-wide.')).toBeInTheDocument();
    // The list is read again after a refusal, which rebuilds the picker: retry until the second add is sent.
    await waitFor(async () => {
      await fireEvent.change(screen.getByLabelText('Folder for scoped'), { target: { value: 'f3' } });
      await fireEvent.click(screen.getByRole('button', { name: 'Add grant' }));
      expect(server.calls.filter((c) => c.method === 'PUT')).toHaveLength(2);
    });
    expect(await screen.findByText(/at most 200/)).toBeInTheDocument();
  });
});
