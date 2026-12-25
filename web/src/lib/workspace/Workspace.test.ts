import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import { chooseItem, inlineStyles, itemNames, openMenu } from '../menu.test-util';
import Workspace from './Workspace.svelte';

const replaceState = vi.hoisted(() => vi.fn());
const goto = vi.hoisted(() => vi.fn());
vi.mock('$app/navigation', () => ({ replaceState, goto }));

const ws = '/api/workspaces/w1';
const workspaces = (role: string, runFleet = false): Reply => ({
  status: 200,
  body: {
    workspaces: [
      { id: 'w1', name: 'Client A', color: '', role, runFleet },
      { id: 'w2', name: 'Client B', color: '', role: 'viewer' },
    ],
  },
});
const folders: Reply = {
  status: 200,
  body: {
    folders: [
      { id: 'f2', parentId: null, name: 'Paris', sortOrder: 0 },
      { id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 },
      { id: 'f3', parentId: 'f1', name: 'DC1', sortOrder: 0 },
    ],
  },
};
const noSmart: Reply = { status: 200, body: { smartFolders: [] } };
const host = (id: string, name: string, folderId: string | null, env: string | null) => ({
  id,
  folderId,
  name,
  environment: { value: env, source: env ? 'folder' : 'default' },
  tags: { own: [], inherited: { value: [], source: 'default' } },
});
const frankfurtHosts: Reply = {
  status: 200,
  body: { hosts: [host('h1', 'db-01', 'f1', 'prod'), host('h2', 'web-01', 'f1', null)], next: null },
};
const unfiled: Reply = { status: 200, body: { hosts: [], next: null } };

function routes(role = 'operator', extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/workspaces': workspaces(role),
    [`GET ${ws}/folders`]: folders,
    [`GET ${ws}/smart-folders`]: noSmart,
    [`GET ${ws}/hosts?folder=f1&limit=500`]: frankfurtHosts,
    [`GET ${ws}/hosts?unfiled=true&limit=500`]: unfiled,
    ...extra,
  });
}

function start() {
  return render(Workspace, { context: apiContext(new Api(() => {})) });
}

async function tree() {
  await screen.findByRole('treeitem', { name: 'Unfiled' });
  return screen.getByRole('tree', { name: 'Folders and hosts' });
}
const item = (name: string | RegExp) => screen.getByRole('treeitem', { name });

async function key(k: string) {
  await fireEvent.keyDown(document.activeElement!, { key: k });
}

beforeEach(() => {
  history.replaceState(null, '', '/');
  replaceState.mockClear();
  goto.mockClear();
});

afterEach(() => vi.unstubAllGlobals());

describe('workspace', () => {
  it('opens the first workspace and lists its folders in order', async () => {
    routes();
    start();
    await tree();
    expect(screen.getByLabelText('Workspace')).toHaveValue('w1');
    expect(screen.getByRole('option', { name: 'Client A (operator)' })).toBeInTheDocument();
    const names = screen.getAllByRole('treeitem').map((el) => el.textContent?.trim());
    expect(names).toEqual(['Frankfurt', 'Paris', 'Unfiled']);
    expect(replaceState).toHaveBeenCalledWith(expect.objectContaining({ search: '?w=w1' }), {});
  });

  it('opens the workspace named in the URL', async () => {
    history.replaceState(null, '', '/?w=w2');
    fakeServer({
      'GET /api/workspaces': workspaces('operator'),
      'GET /api/workspaces/w2/folders': { status: 200, body: { folders: [] } },
      'GET /api/workspaces/w2/smart-folders': noSmart,
    });
    start();
    await tree();
    expect(screen.getByLabelText('Workspace')).toHaveValue('w2');
    // A viewer in w2: nothing to add.
    expect(screen.queryByRole('button', { name: 'Add' })).not.toBeInTheDocument();
  });

  it('has no picker with only one workspace, and keeps its name as a title', async () => {
    fakeServer({
      'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w2', name: 'Lab', color: '', role: 'viewer' }] } },
      'GET /api/workspaces/w2/folders': { status: 200, body: { folders: [] } },
      'GET /api/workspaces/w2/smart-folders': noSmart,
    });
    start();
    await tree();
    expect(screen.queryByLabelText('Workspace')).not.toBeInTheDocument();
    expect(screen.getByTitle('Workspace: Lab')).toBeInTheDocument();
  });

  it('says so when the user has no workspace', async () => {
    fakeServer({ 'GET /api/workspaces': { status: 200, body: { workspaces: [] } } });
    start();
    expect(await screen.findByText(/not a member of any workspace/)).toBeInTheDocument();
  });

  it('is navigated by keyboard and shows the environment on every host', async () => {
    routes();
    start();
    await tree();
    const frankfurt = item('Frankfurt');
    expect(frankfurt).toHaveAttribute('tabindex', '0');
    expect(item('Paris')).toHaveAttribute('tabindex', '-1');
    frankfurt.focus();
    await key('ArrowRight');
    expect(frankfurt).toHaveAttribute('aria-expanded', 'true');
    await screen.findByRole('treeitem', { name: /db-01/ });
    await key('ArrowRight');
    expect(document.activeElement).toBe(item('DC1'));
    expect(item('DC1')).toHaveAttribute('aria-level', '2');
    await key('ArrowDown');
    const db = item(/db-01/);
    expect(document.activeElement).toBe(db);
    expect(within(db).getByText('prod')).toHaveClass('lr-env--prod');
    expect(within(item(/web-01/)).getByText('no env')).toBeInTheDocument();
    await key('Enter');
    expect(db).toHaveAttribute('aria-selected', 'true');
    const detail = screen.getByRole('complementary', { name: 'Detail' });
    expect(within(detail).getByRole('heading', { name: 'db-01' })).toBeInTheDocument();
    expect(within(detail).getByText('in Frankfurt')).toBeInTheDocument();
    await key('ArrowLeft');
    expect(document.activeElement).toBe(frankfurt);
    await key('ArrowLeft');
    expect(frankfurt).toHaveAttribute('aria-expanded', 'false');
    await key('End');
    expect(document.activeElement).toBe(item('Unfiled'));
    await key('Home');
    expect(document.activeElement).toBe(frankfurt);
    await key('p');
    expect(document.activeElement).toBe(item('Paris'));
  });

  it('shows a failed host list and retries it with Enter', async () => {
    routes('operator', {
      [`GET ${ws}/hosts?unfiled=true&limit=500`]: [
        { status: 500, body: { error: 'Something went wrong.' } },
        { status: 200, body: { hosts: [host('h9', 'loose-01', null, 'lab')], next: null } },
      ],
    });
    start();
    await tree();
    await fireEvent.click(item('Unfiled'));
    const failed = await screen.findByRole('treeitem', { name: /Something went wrong\. Press Enter/ });
    failed.focus();
    await key('Enter');
    expect(await screen.findByRole('treeitem', { name: /loose-01/ })).toBeInTheDocument();
  });

  it('pages a long host list with "Show more hosts"', async () => {
    const server = routes('operator', {
      [`GET ${ws}/hosts?unfiled=true&limit=500`]: { status: 200, body: { hosts: [host('a', 'a-01', null, 'lab')], next: 'c1' } },
      [`GET ${ws}/hosts?unfiled=true&limit=500&cursor=c1`]: { status: 200, body: { hosts: [host('b', 'b-01', null, 'lab')], next: null } },
    });
    start();
    await tree();
    await fireEvent.click(item('Unfiled'));
    await fireEvent.click(await screen.findByRole('treeitem', { name: 'Show more hosts' }));
    expect(await screen.findByRole('treeitem', { name: /b-01/ })).toBeInTheDocument();
    expect(screen.queryByRole('treeitem', { name: 'Show more hosts' })).not.toBeInTheDocument();
    expect(server.calls.some((c) => c.path.endsWith('cursor=c1'))).toBe(true);
  });

  it('creates a folder inside the selected folder', async () => {
    const server = routes('operator', {
      [`POST ${ws}/folders`]: { status: 201, body: { id: 'f4', parentId: 'f1', name: 'DC2', sortOrder: 0 } },
      [`GET ${ws}/folders`]: [
        folders,
        { status: 200, body: { folders: [...(folders.body as { folders: unknown[] }).folders, { id: 'f4', parentId: 'f1', name: 'DC2', sortOrder: 0 }] } },
      ],
    });
    start();
    await tree();
    await fireEvent.click(item('Frankfurt'));
    await chooseItem('Add', 'New folder');
    const dialog = screen.getByRole('dialog', { name: 'New folder in Frankfurt' });
    await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: 'DC2' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(server.bodyOf('POST', `${ws}/folders`)).toEqual({ name: 'DC2', parentId: 'f1' });
    expect(item('DC2')).toHaveAttribute('aria-selected', 'true');
  });

  it('creates a host outside any folder when nothing is selected', async () => {
    const server = routes('admin', {
      [`POST ${ws}/hosts`]: { status: 201, body: { id: 'h5', folderId: null, name: 'lab-01', notes: '' } },
      [`GET ${ws}/hosts?unfiled=true&limit=500`]: [
        unfiled,
        { status: 200, body: { hosts: [host('h5', 'lab-01', null, null)], next: null } },
      ],
    });
    start();
    await tree();
    await chooseItem('Add', 'New host');
    const dialog = screen.getByRole('dialog', { name: 'New host' });
    expect(within(dialog).getByLabelText('Folder')).toHaveDisplayValue('No folder (Unfiled)');
    await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: 'lab-01' } });
    await fireEvent.submit(within(dialog).getByLabelText('Name').closest('form')!);
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(server.bodyOf('POST', `${ws}/hosts`)).toEqual({ name: 'lab-01', folderId: null });
    expect(await screen.findByRole('treeitem', { name: /lab-01/ })).toHaveAttribute('aria-selected', 'true');
  });

  it('renames with F2 and shows the server refusal in the dialog', async () => {
    const server = routes('operator', {
      [`PATCH ${ws}/folders/f2`]: { status: 409, body: { error: 'A folder with that name already exists here.' } },
    });
    start();
    await tree();
    item('Paris').focus();
    await key('F2');
    const dialog = screen.getByRole('dialog', { name: 'Rename folder Paris' });
    const input = within(dialog).getByLabelText('Name');
    expect(input).toHaveValue('Paris');
    expect(document.activeElement).toBe(input);
    await fireEvent.input(input, { target: { value: 'Frankfurt' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Rename' }));
    expect(await within(dialog).findByText('A folder with that name already exists here.')).toBeInTheDocument();
    expect(server.bodyOf('PATCH', `${ws}/folders/f2`)).toEqual({ name: 'Frankfurt' });
    // The typed name is not saved, so Escape asks before it is thrown away.
    await fireEvent.keyDown(dialog, { key: 'Escape' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Discard' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(document.activeElement).toBe(item('Paris'));
  });

  it('deletes with the Delete key after a confirmation that names the item', async () => {
    const server = routes('operator', {
      [`DELETE ${ws}/folders/f2`]: { status: 204 },
      [`GET ${ws}/folders`]: [folders, { status: 200, body: { folders: [] } }],
    });
    start();
    await tree();
    item('Paris').focus();
    await key('Delete');
    const dialog = screen.getByRole('dialog', { name: 'Delete folder Paris?' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete Paris' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([`DELETE ${ws}/folders/f2`]);
    expect(screen.queryByRole('treeitem', { name: 'Paris' })).not.toBeInTheDocument();
  });

  it('gives a viewer no way to change the tree', async () => {
    const server = routes('viewer');
    start();
    await tree();
    expect(screen.queryByRole('button', { name: 'Add' })).not.toBeInTheDocument();
    expect(itemNames(await openMenu('Tools'))).toEqual(['Export workspace…']);
    expect(itemNames(await openMenu('Actions for Paris'))).toEqual(['Hardware status']);
    await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    item('Paris').focus();
    await key('F2');
    await key('Delete');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(server.writes()).toEqual([]);
  });

  it('lists smart folders and their hosts', async () => {
    routes('operator', {
      [`GET ${ws}/smart-folders`]: {
        status: 200,
        body: { smartFolders: [{ id: 's1', name: 'All prod', filter: {} }, { id: 's2', name: 'Broken', filter: null, corrupt: true }] },
      },
      [`GET ${ws}/smart-folders/s1/hosts?limit=500`]: { status: 200, body: { hosts: [host('h1', 'db-01', 'f1', 'prod')], next: null } },
    });
    start();
    await tree();
    await fireEvent.click(item('Smart folders'));
    await fireEvent.click(item('All prod'));
    expect(await screen.findByRole('treeitem', { name: /db-01/ })).toHaveAttribute('aria-level', '3');
    await fireEvent.click(item('Broken'));
    expect(item('This filter can no longer be read.')).toBeInTheDocument();
  });

  it('sets no inline style anywhere (the CSP blocks them)', async () => {
    routes();
    const { container } = start();
    await tree();
    await fireEvent.click(item('Frankfurt'));
    await screen.findByRole('treeitem', { name: /db-01/ });
    await chooseItem('Add', 'New folder');
    expect(inlineStyles(container.ownerDocument.body)).toEqual([]);
    await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
    await openMenu('Actions for db-01');
    expect(inlineStyles(container.ownerDocument.body)).toEqual([]);
  });

  it('refuses a malformed answer rather than showing it', async () => {
    fakeServer({ 'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'A', role: 'owner' }] } } });
    start();
    expect(await screen.findByRole('alert')).toHaveTextContent('does not understand');
  });

  it('opens the fleet status of Unfiled from its detail and of a smart folder from the palette', async () => {
    const server = routes('viewer', {
      [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [{ id: 's1', name: 'Racked', corrupt: false }] } },
      [`GET ${ws}/hosts?unfiled=true&limit=1000`]: unfiled,
      [`GET ${ws}/smart-folders/s1/hosts?limit=1000`]: frankfurtHosts,
    });
    start();
    await tree();
    await fireEvent.click(item('Unfiled'));
    const aside = screen.getByRole('complementary', { name: 'Detail' });
    await fireEvent.click(within(aside).getByRole('button', { name: 'Hardware status' }));
    expect(await screen.findByRole('heading', { name: 'Hardware status: Unfiled' })).toBeInTheDocument();
    expect(await screen.findByText('No hosts here.')).toBeInTheDocument();
    expect(document.querySelector('section[aria-label="Tabs"]')).toHaveAttribute('hidden');

    await fireEvent.click(item('Smart folders'));
    await fireEvent.click(await screen.findByRole('treeitem', { name: /Racked/ }));
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await fireEvent.click(await screen.findByRole('option', { name: 'Show hardware status of Racked' }));
    expect(await screen.findByRole('heading', { name: 'Hardware status: Racked' })).toBeInTheDocument();
    await waitFor(() => expect(server.calls.some((c) => c.path === `${ws}/smart-folders/s1/hosts?limit=1000`)).toBe(true));
    expect(await screen.findByRole('button', { name: 'db-01' })).toBeInTheDocument();
  });
  it.each([
    ['operator', true],
    ['viewer', false],
  ])('offers Discover devices in the palette to an %s: %s', async (role, shown) => {
    routes(role as string);
    start();
    await tree();
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await screen.findByRole('option', { name: 'Switch to dark theme' });
    expect(!!screen.queryByRole('option', { name: 'Discover devices' })).toBe(shown);
  });

  it('opens Run Command with the selection from the toolbar, the palette and a smart folder (T9.3c)', async () => {
    routes('operator', {
      'GET /api/workspaces': workspaces('operator', true),
      [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [{ id: 's1', name: 'Racked', corrupt: false }] } },
      [`GET ${ws}/smart-folders/s1/hosts?limit=500`]: frankfurtHosts,
    });
    start();
    await tree();
    await chooseItem('Tools', 'Run command…');
    expect(goto).toHaveBeenLastCalledWith('/runs?w=w1');

    await fireEvent.click(item('Smart folders'));
    await fireEvent.click(await screen.findByRole('treeitem', { name: /Racked/ }));
    const aside = screen.getByRole('complementary', { name: 'Detail' });
    await fireEvent.click(within(aside).getByRole('button', { name: 'Run command on Racked' }));
    expect(goto).toHaveBeenLastCalledWith('/runs?w=w1&smart=s1');

    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await fireEvent.click(await screen.findByRole('option', { name: 'Run command on Racked…' }));
    await waitFor(() => expect(goto).toHaveBeenLastCalledWith('/runs?w=w1&smart=s1'));
  });

  it('offers no Run Command without the grant', async () => {
    routes('operator');
    start();
    await tree();
    expect(itemNames(await openMenu('Tools'))).toEqual(['Export workspace…']);
    await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await screen.findByRole('option', { name: 'Switch to dark theme' });
    expect(screen.queryByRole('option', { name: /Run command/ })).not.toBeInTheDocument();
  });
});
