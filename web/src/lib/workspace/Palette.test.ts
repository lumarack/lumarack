import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import { chooseItem } from '../menu.test-util';
import { themeKey } from '../shell';
import { cleanQuery, debounceMs, HostSearch, matchActions, maxQuery } from './palette-search.svelte';
import Workspace from './Workspace.svelte';

const nav = vi.hoisted(() => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
vi.mock('$app/navigation', () => nav);

const ws = '/api/workspaces/w1';
const filterPath = `POST ${ws}/hosts/filter?limit=20`;
const workspaces = (role: string): Reply => ({
  status: 200,
  body: {
    workspaces: [
      { id: 'w1', name: 'Client A', role },
      { id: 'w2', name: 'Client B', role: 'viewer' },
    ],
  },
});
const folders: Reply = {
  status: 200,
  body: {
    folders: [
      { id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 },
      { id: 'f3', parentId: 'f1', name: 'DC1', sortOrder: 0 },
    ],
  },
};
const smart: Reply = { status: 200, body: { smartFolders: [{ id: 's1', name: 'All prod', corrupt: false }] } };
const host = (id: string, name: string, folderId: string | null, env: string | null) => ({
  id,
  folderId,
  name,
  environment: { value: env, source: env ? 'folder' : 'default' },
});
const page = (...hosts: unknown[]): Reply => ({ status: 200, body: { hosts, next: null } });

function routes(role = 'operator', extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/workspaces': workspaces(role),
    [`GET ${ws}/folders`]: folders,
    [`GET ${ws}/smart-folders`]: smart,
    [`GET ${ws}/hosts?folder=f1&limit=500`]: page(host('h1', 'db-01', 'f1', 'prod')),
    [`GET ${ws}/hosts?folder=f3&limit=500`]: page(host('h3', 'db-03', 'f3', 'staging')),
    [`GET ${ws}/hosts?unfiled=true&limit=500`]: page(host('h9', 'db-09', null, null)),
    [filterPath]: page(host('h3', 'db-03', 'f3', 'staging'), host('h9', 'db-09', null, null)),
    ...extra,
  });
}

function start() {
  return render(Workspace, { context: apiContext(new Api(() => {})) });
}

async function openPalette() {
  await screen.findByRole('treeitem', { name: 'Unfiled' });
  await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
  return screen.getByRole('dialog', { name: 'Command palette' });
}

const box = () => screen.getByRole('combobox', { name: 'Search hosts, folders and actions' });
const options = () => within(screen.getByRole('listbox', { name: 'Results' })).queryAllByRole('option');
const activeOption = () => document.getElementById(box().getAttribute('aria-activedescendant') ?? '');
const key = (k: string, init: KeyboardEventInit = {}) => fireEvent.keyDown(box(), { key: k, ...init });
const type = (text: string) => fireEvent.input(box(), { target: { value: text } });

beforeEach(() => {
  history.replaceState(null, '', '/');
  nav.replaceState.mockClear();
  nav.pushState.mockClear();
  localStorage.clear();
  delete document.documentElement.dataset.theme;
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('command palette', () => {
  it('opens on Ctrl+K and on Cmd+K, focused on its search field', async () => {
    routes();
    start();
    const dialog = await openPalette();
    expect(dialog).toHaveAttribute('aria-modal', 'true');
    expect(box()).toHaveFocus();
    expect(box()).toHaveAttribute('maxlength', String(maxQuery));
    await key('Escape');
    expect(screen.queryByRole('dialog')).toBeNull();
    await fireEvent.keyDown(window, { key: 'K', metaKey: true });
    expect(screen.getByRole('dialog', { name: 'Command palette' })).toBeInTheDocument();
  });

  it('selects a host found by part of its name with Enter, opening the tree down to it', async () => {
    const server = routes();
    start();
    await openPalette();
    await type('db');
    expect(await screen.findByRole('option', { name: /db-03/ })).toBeInTheDocument();
    expect(server.bodyOf('POST', `${ws}/hosts/filter?limit=20`)).toEqual({
      filter: { all: [{ field: 'text', op: 'contains', value: 'db' }] },
    });
    expect(server.calls.filter((c) => c.method === 'POST')).toHaveLength(1);

    await key('Enter');
    await waitFor(() => expect(screen.getByRole('treeitem', { name: /db-03/ })).toHaveAttribute('aria-selected', 'true'));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.getByRole('treeitem', { name: 'Frankfurt' })).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByRole('treeitem', { name: 'DC1' })).toHaveAttribute('aria-expanded', 'true');
    await waitFor(() => expect(screen.getByRole('treeitem', { name: /db-03/ })).toHaveFocus());
    expect(nav.pushState).toHaveBeenLastCalledWith(expect.objectContaining({ search: '?w=w1&host=h3' }), {});
  });

  it('shows the environment and folder path on every host result', async () => {
    routes();
    start();
    await openPalette();
    await type('db');
    const hosts = within(await screen.findByRole('group', { name: 'Hosts' })).getAllByRole('option');
    expect(hosts).toHaveLength(2);
    expect(hosts[0]).toHaveTextContent(/db-03\s*staging\s*Frankfurt \/ DC1/);
    expect(hosts[1]).toHaveTextContent(/db-09\s*no env\s*Unfiled/);
    for (const h of hosts) expect(h.querySelector('.lr-env')).not.toBeNull();
  });

  it('runs the first host when Enter comes before the search answers', async () => {
    routes();
    start();
    await openPalette();
    await type('db');
    await key('Enter');
    await waitFor(() => expect(screen.getByRole('treeitem', { name: /db-03/ })).toHaveAttribute('aria-selected', 'true'));
  });

  it('drops a deferred Enter after another key, and never runs an action from it', async () => {
    routes('operator', { [filterPath]: page() });
    start();
    await openPalette();
    await type('new');
    await key('Enter');
    await waitFor(() => expect(screen.queryByText('Searching hosts…')).toBeNull());
    // No host matched: the first option is "New host", which a deferred Enter does not run.
    expect(screen.getByRole('dialog', { name: 'Command palette' })).toBeInTheDocument();
    expect(screen.queryByRole('dialog', { name: /New host/ })).toBeNull();
  });

  it('forgets a deferred Enter when the query changes', async () => {
    routes();
    start();
    await openPalette();
    await type('db');
    await key('Enter');
    await key('-');
    await type('db-');
    await screen.findByRole('option', { name: /db-03/ });
    expect(screen.getByRole('dialog', { name: 'Command palette' })).toBeInTheDocument();
    expect(screen.getByRole('treeitem', { name: 'Frankfurt' })).toHaveAttribute('aria-expanded', 'false');
  });

  it('closes on a press on the backdrop', async () => {
    routes();
    start();
    const dialog = await openPalette();
    await fireEvent.mouseDown(dialog.parentElement!);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('closes on a workspace switch and drops a search answer that arrives after it', async () => {
    routes('operator', {
      'GET /api/workspaces/w2/folders': { status: 200, body: { folders: [] } },
      'GET /api/workspaces/w2/smart-folders': { status: 200, body: { smartFolders: [] } },
    });
    const fake = globalThis.fetch;
    let release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    let posted = 0;
    vi.stubGlobal('fetch', async (path: string, init?: RequestInit) => {
      if (init?.method === 'POST') {
        posted++;
        await held;
      }
      return fake(path, init);
    });
    start();
    await openPalette();
    await type('db');
    await waitFor(() => expect(posted).toBe(1));
    await fireEvent.change(screen.getByRole('combobox', { name: 'Workspace' }), { target: { value: 'w2' } });
    expect(screen.queryByRole('dialog')).toBeNull();
    release();
    await screen.findByRole('treeitem', { name: 'Unfiled' });
    await new Promise((r) => setTimeout(r, 10));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.queryByRole('treeitem', { name: /db-03/ })).toBeNull();
    expect(screen.queryByRole('treeitem', { selected: true })).toBeNull();
  });

  it('matches folders and smart folders in the browser and selects them', async () => {
    const server = routes('operator', { [filterPath]: page() });
    start();
    await openPalette();
    await type('dc');
    const folder = await screen.findByRole('option', { name: /DC1/ });
    expect(folder).toHaveTextContent('Frankfurt');
    await waitFor(() => expect(server.calls.some((c) => c.method === 'POST')).toBe(true));
    await key('Enter');
    await waitFor(() => expect(screen.getByRole('treeitem', { name: 'DC1' })).toHaveAttribute('aria-selected', 'true'));

    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await type('prod');
    await screen.findByRole('option', { name: 'All prod' });
    await waitFor(() => expect(screen.queryByText('Searching hosts…')).toBeNull());
    await key('Enter');
    await waitFor(() => expect(screen.getByRole('treeitem', { name: 'All prod' })).toHaveAttribute('aria-selected', 'true'));
  });

  it('moves with Up, Down, Home and End and keeps Tab inside', async () => {
    routes();
    start();
    await openPalette();
    await type('db');
    await screen.findByRole('option', { name: /db-03/ });
    const all = options();
    expect(activeOption()).toBe(all[0]);
    expect(all[0]).toHaveAttribute('aria-selected', 'true');
    await key('ArrowDown');
    expect(activeOption()).toBe(all[1]);
    await key('End');
    expect(activeOption()).toBe(all[all.length - 1]);
    await key('ArrowDown');
    expect(activeOption()).toBe(all[0]);
    await key('ArrowUp');
    expect(activeOption()).toBe(all[all.length - 1]);
    await key('Home');
    expect(activeOption()).toBe(all[0]);
    expect(await key('Tab')).toBe(false);
    expect(box()).toHaveFocus();
  });

  it('returns focus to where it was on Escape', async () => {
    routes();
    start();
    const picker = await screen.findByRole('combobox', { name: 'Workspace' });
    await screen.findByRole('treeitem', { name: 'Unfiled' });
    picker.focus();
    await fireEvent.keyDown(picker, { key: 'k', ctrlKey: true });
    await key('Escape');
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(picker).toHaveFocus();
  });

  it('renders names as text, never as HTML', async () => {
    routes('operator', { [filterPath]: page(host('hx', '<img src=x onerror=alert(1)>', null, 'lab')) });
    start();
    const dialog = await openPalette();
    await type('img');
    expect(await screen.findByRole('option', { name: /<img src=x/ })).toBeInTheDocument();
    expect(dialog.querySelector('img')).toBeNull();
  });

  it('sends no search for text a host name cannot hold', async () => {
    const server = routes();
    start();
    await openPalette();
    await type('db‮');
    expect(await screen.findByText('No name or address holds this text.')).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, debounceMs + 50));
    expect(server.calls.some((c) => c.method === 'POST')).toBe(false);
  });

  it('shows a failed search and that only the first hosts are listed', async () => {
    routes('operator', {
      [filterPath]: [
        { status: 500, body: { error: 'Something went wrong.' } },
        { status: 200, body: { hosts: [host('h1', 'db-01', 'f1', 'prod')], next: 'c2' } },
      ],
    });
    start();
    await openPalette();
    await type('db');
    expect(await screen.findByText(/Hosts could not be searched/)).toBeInTheDocument();
    await type('db-');
    expect(await screen.findByText('Showing the first 1 hosts. Type more to narrow the search.')).toBeInTheDocument();
  });

  it('lists only the actions an operator can take, and none that write for a viewer', async () => {
    routes('operator');
    start();
    await openPalette();
    expect(screen.getByRole('option', { name: 'New host' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'New folder' })).toBeInTheDocument();
    expect(screen.getByRole('option', { name: 'Switch to workspace Client B (viewer)' })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /^Move/ })).toBeNull();
    await key('Escape');

    await fireEvent.click(screen.getByRole('treeitem', { name: 'Frankfurt' }));
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await type('move');
    await fireEvent.click(await screen.findByRole('option', { name: 'Move folder Frankfurt to…' }));
    expect(await screen.findByRole('dialog', { name: /Move folder Frankfurt/ })).toBeInTheDocument();
  });

  it('hides new and move actions from viewers', async () => {
    routes('viewer');
    start();
    await openPalette();
    const labels = options().map((o) => o.textContent?.trim());
    expect(labels).toEqual(['Open the host status of all hosts', 'Open credential profiles', 'Open recordings', 'Export workspace Client A…', 'Switch to dark theme', 'Switch to workspace Client B (viewer)']);
  });

  it('opens the new host dialog from its action', async () => {
    routes('operator', { [filterPath]: page() });
    start();
    await openPalette();
    await type('new host');
    await waitFor(() => expect(activeOption()).toHaveTextContent('New host'));
    await waitFor(() => expect(screen.queryByText('Searching hosts…')).toBeNull());
    await key('Enter');
    expect(await screen.findByRole('dialog', { name: 'New host' })).toBeInTheDocument();
    expect(screen.queryByRole('dialog', { name: 'Command palette' })).toBeNull();
  });

  it('toggles the theme and remembers it', async () => {
    routes();
    start();
    await openPalette();
    await type('theme');
    await fireEvent.click(await screen.findByRole('option', { name: 'Switch to dark theme' }));
    await waitFor(() => expect(document.documentElement.dataset.theme).toBe('dark'));
    expect(localStorage.getItem(themeKey)).toBe('dark');
    // The theme, the dark one to come back to, and that the system was followed.
    expect(localStorage.length).toBe(3);
  });

  it('opens the credential profiles of the current workspace', async () => {
    routes('viewer');
    start();
    await openPalette();
    await type('credential');
    await fireEvent.click(await screen.findByRole('option', { name: 'Open credential profiles' }));
    await waitFor(() => expect(nav.goto).toHaveBeenCalledWith('/credentials?w=w1'));
  });

  it('does not open over another dialog', async () => {
    routes();
    start();
    await screen.findByRole('treeitem', { name: 'Unfiled' });
    await chooseItem('Add', 'New folder');
    expect(screen.getByRole('dialog', { name: /^New folder/ })).toBeInTheDocument();
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(screen.queryByRole('dialog', { name: 'Command palette' })).toBeNull();
  });
});

describe('palette sources', () => {
  it('bounds and cleans the query', () => {
    expect(cleanQuery('  db-01  ')).toBe('db-01');
    expect(cleanQuery('x'.repeat(100))).toHaveLength(maxQuery);
    expect(cleanQuery('db\u0000')).toBe('');
    expect(cleanQuery('db​01')).toBe('');
    // At most 128 bytes of UTF-8, as the server bounds a name.
    expect(cleanQuery('é'.repeat(64))).toHaveLength(64);
    expect(cleanQuery('€'.repeat(64))).toHaveLength(42);
  });

  it('bounds the actions it lists', () => {
    const many = Array.from({ length: 30 }, (_, i) => ({ id: String(i), label: `Action ${i}`, run: () => {} }));
    expect(matchActions(many, '')).toHaveLength(20);
    expect(matchActions(many, 'action 2').map((a) => a.id)).toEqual(['2', '20', '21', '22', '23', '24', '25', '26', '27', '28', '29']);
  });

  it('debounces typing and drops an answer that a newer query overtook', async () => {
    vi.useFakeTimers();
    const answers: Array<(r: Response) => void> = [];
    const fetchFn = vi.fn(
      () =>
        new Promise<Response>((resolve) => {
          answers.push(resolve);
        }),
    );
    vi.stubGlobal('fetch', fetchFn);
    const search = new HostSearch(new Api(() => {}), 'w1');
    search.query('d');
    search.query('db');
    await vi.advanceTimersByTimeAsync(debounceMs);
    expect(fetchFn).toHaveBeenCalledTimes(1);
    search.query('db-0');
    await vi.advanceTimersByTimeAsync(debounceMs);
    expect(fetchFn).toHaveBeenCalledTimes(2);

    const json = (hosts: unknown[]) =>
      new Response(JSON.stringify({ hosts, next: null }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    answers[1](json([host('h2', 'db-02', null, 'lab')]));
    await vi.waitFor(() => expect(search.state.phase).toBe('ready'));
    answers[0](json([host('h1', 'db-01', null, 'prod')]));
    await vi.advanceTimersByTimeAsync(0);
    expect(search.state).toEqual({ phase: 'ready', more: false, hosts: [expect.objectContaining({ name: 'db-02' })] });
  });
});
