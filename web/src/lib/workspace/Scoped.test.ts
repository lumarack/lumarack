// What a folder-scoped member sees (T10.1c2): ancestor-only folders greyed
// and inert, hidden setting sources as "from a parent folder", the "Limited
// access" marker in the picker, and policy reads the server refuses.
import { fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer } from '../fake-server.test-util';
import { listWorkspaces, type Folder } from './api';
import { sourceText, valueText } from './detail';
import { TreeModel } from './tree-model.svelte';
import Workspace from './Workspace.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), goto: vi.fn() }));

const ws = '/api/workspaces/w1';
const host = (id: string, name: string, folderId: string) => ({
  id,
  folderId,
  name,
  environment: { value: 'prod', source: 'folder' },
  tags: { own: [], inherited: { value: [], source: 'default' } },
});

function routes() {
  return fakeServer({
    'GET /api/workspaces': {
      status: 200,
      body: {
        workspaces: [
          { id: 'w1', name: 'Client A', color: '', role: 'none', scope: 'folders' },
          { id: 'w2', name: 'Client B', color: '', role: 'viewer' },
        ],
      },
    },
    [`GET ${ws}/folders`]: {
      status: 200,
      body: {
        folders: [
          { id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0, ancestorOnly: true },
          { id: 'f3', parentId: 'f1', name: 'DC1', sortOrder: 0 },
        ],
      },
    },
    [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
    [`GET ${ws}/hosts?folder=f3&limit=500`]: { status: 200, body: { hosts: [host('h1', 'db-01', 'f3')], next: null } },
    [`GET ${ws}/hosts?unfiled=true&limit=500`]: { status: 200, body: { hosts: [], next: null } },
  });
}

beforeEach(() => history.replaceState(null, '', '/'));
afterEach(() => vi.unstubAllGlobals());

describe('limited access', () => {
  it('marks the workspace in the picker instead of the base role, and keeps a base role of none', async () => {
    routes();
    render(Workspace, { context: apiContext(new Api(() => {})) });
    await screen.findByRole('treeitem', { name: 'Unfiled' });
    expect(screen.getByRole('option', { name: 'Client A (Limited access)' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Client B (viewer)' })).toBeInTheDocument();
    expect(screen.getByText(/Limited access: you see only the folders/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add' })).not.toBeInTheDocument();
  });

  it('reads scope from the workspace list', async () => {
    routes();
    const res = await listWorkspaces(new Api(() => {}));
    expect(res.ok && res.data.map((w) => w.limited)).toEqual([true, false]);
  });

  it('greys an ancestor-only folder: it opens to show the way down but is not selected, dragged or loaded', async () => {
    const server = routes();
    render(Workspace, { context: apiContext(new Api(() => {})) });
    const top = await screen.findByRole('treeitem', { name: /Frankfurt/ });
    expect(top).toHaveAttribute('aria-disabled', 'true');
    expect(top).not.toHaveAttribute('draggable');
    expect(top).not.toHaveAttribute('aria-selected');
    // No menu on a folder that is only the way down.
    expect(screen.queryByRole('button', { name: 'Actions for Frankfurt' })).not.toBeInTheDocument();
    await fireEvent.click(top);
    expect(top).toHaveAttribute('aria-expanded', 'true');
    expect(top).not.toHaveAttribute('aria-selected');
    const dc1 = await screen.findByRole('treeitem', { name: 'DC1' });
    expect(dc1).not.toHaveAttribute('aria-disabled');
    await fireEvent.click(dc1);
    expect(dc1).toHaveAttribute('aria-selected', 'true');
    expect(server.calls.some((c) => c.path.includes('folder=f1'))).toBe(false);
  });
});

describe('tree model', () => {
  it('never moves an ancestor-only folder or drops onto one', () => {
    const m = new TreeModel(new Api(() => {}), 'w1');
    const top: Folder = { id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0, ancestorOnly: true };
    const dc: Folder = { id: 'f3', parentId: 'f1', name: 'DC1', sortOrder: 0 };
    const other: Folder = { id: 'f4', parentId: 'f1', name: 'DC2', sortOrder: 0 };
    m.folders = [top, dc, other];
    m.expanded['folder:f1'] = true;
    const row = (id: string) => m.rows.find((r) => r.key === `folder:${id}`)!;
    expect(m.canMove(row('f1'), null)).toBe(false);
    expect(m.canMove(row('f3'), 'f1')).toBe(false);
    expect(m.canMove(row('f3'), 'f4')).toBe(true);
    // No host rows or load under the ancestor-only folder.
    expect(m.rows.map((r) => r.key)).toEqual(['folder:f1', 'folder:f3', 'folder:f4', 'unfiled']);
  });
});

describe('hidden setting sources', () => {
  const base = { value: 'prod', source: 'folder' as const, folderId: null, path: [], name: null };
  it('says "from a parent folder" and hides a jump host the member cannot view', () => {
    expect(sourceText({ ...base, sourceHidden: true }, { host: 'h1' })).toBe('From a parent folder');
    expect(sourceText({ ...base, folderId: 'f9', path: ['A', 'B'] }, { host: 'h1' })).toBe('From A / B');
    expect(valueText('jump_host', { ...base, value: null, source: 'host', valueHidden: true }, () => undefined)).toBe(
      'A host you cannot view',
    );
  });
});
