// The files listing's selection, Download and row menu (R0.14 A6).
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { itemNames } from '../menu.test-util';
import { shellContext } from '../shell';
import FileSide from './FileSide.svelte';
import { Side } from './file-side.svelte';

const sftp = '/api/workspaces/w1/hosts/h1/endpoints/e1/sftp';
const entry = (name: string, kind: string) => ({ name, kind, size: 1, mode: '-rw-r--r--', modified: '2026-11-30T10:00:00Z' });
const listing: Reply = {
  status: 200,
  body: { path: '/srv', home: '/srv', truncated: false, entries: [entry('docs', 'dir'), entry('a.txt', 'file'), entry('b.txt', 'file'), entry('notes.txt', 'file')] },
};

async function start({ desktop = false, local = false } = {}) {
  const server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    [`POST ${sftp}/list`]: listing,
    [`POST ${sftp}/delete`]: { status: 204 },
    'POST /api/desktop/files/list': { status: 200, body: { truncated: false, entries: [entry('a.txt', 'file')] } },
    'POST /api/desktop/save': { status: 200, body: { saved: true, name: 'saved.txt' } },
  });
  const api = new Api(() => {});
  await api.session();
  const side = new Side(
    api,
    local
      ? { kind: 'folder', id: 'f1', name: 'Work', path: 'C:/Work' }
      : { kind: 'host', workspace: 'w1', hostId: 'h1', endpointId: 'e1', hostName: 'db-01', environment: 'lab', endpoint: '10.0.0.5:22' },
  );
  await side.load('');
  const context = new Map<symbol, unknown>([
    ...apiContext(api),
    ...shellContext({ logout: () => {}, instanceAdmin: () => false, desktop: () => desktop }),
  ]);
  const onCopy = vi.fn();
  const onEdit = vi.fn();
  render(FileSide, {
    props: { side, titled: false, dropping: false, onCopy, onEdit, onPick: () => {}, onDragRows: () => {}, onDragOver: () => {}, onDragLeave: () => {}, onDrop: () => {} },
    context,
  });
  return { server, onCopy, onEdit };
}

const row = (name: string) => screen.getAllByRole('row').find((r) => r.querySelector('.name-cell')?.textContent?.trim() === name)!;
const selected = () =>
  screen
    .getAllByRole('row')
    .filter((r) => r.getAttribute('aria-selected') === 'true')
    .map((r) => r.querySelector('.name-cell')!.textContent!.trim());
const bar = () => screen.getByRole('toolbar');
const button = (name: string) => within(bar()).getByRole('button', { name });

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('the files selection', () => {
  it('selects and names the clicked row, and Delete acts on it', async () => {
    const { server } = await start();
    expect(within(bar()).getByText('Nothing selected')).toBeInTheDocument();
    await fireEvent.click(row('notes.txt'));
    expect(selected()).toEqual(['notes.txt']);
    expect(within(bar()).getByText('"notes.txt" selected')).toBeInTheDocument();
    await fireEvent.click(button('Delete'));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Delete notes.txt' }));
    await waitFor(() => expect(server.bodyOf('POST', `${sftp}/delete`)).toMatchObject({ name: 'notes.txt' }));
  });

  it('counts a Ctrl and a Shift selection', async () => {
    await start();
    await fireEvent.click(row('a.txt'));
    await fireEvent.click(row('notes.txt'), { ctrlKey: true });
    expect(selected()).toEqual(['a.txt', 'notes.txt']);
    expect(within(bar()).getByText('2 items selected')).toBeInTheDocument();
    await fireEvent.click(row('a.txt'));
    await fireEvent.click(row('notes.txt'), { shiftKey: true });
    expect(selected()).toEqual(['a.txt', 'b.txt', 'notes.txt']);
    expect(within(bar()).getByText('3 items selected')).toBeInTheDocument();
  });
});

describe('the row menu', () => {
  it('opens on a right click, selecting a row outside the selection first', async () => {
    const { onCopy } = await start();
    await fireEvent.click(row('a.txt'));
    await fireEvent.contextMenu(row('notes.txt'), { clientX: 5, clientY: 5 });
    expect(selected()).toEqual(['notes.txt']);
    const menu = screen.getByRole('menu', { name: 'Actions on notes.txt' });
    expect(itemNames(menu)).toEqual(['Edit', 'Download', 'Copy to other side', 'Rename', 'Permissions', 'Delete']);
    await fireEvent.click(within(menu).getByRole('menuitem', { name: 'Copy to other side' }));
    expect(onCopy.mock.calls[0][0].map((r: { name: string }) => r.name)).toEqual(['notes.txt']);
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
  });

  it('keeps a selection that holds the row, and offers no Download with a folder', async () => {
    await start();
    await fireEvent.click(row('docs'));
    await fireEvent.click(row('a.txt'), { ctrlKey: true });
    await fireEvent.contextMenu(row('a.txt'));
    expect(selected()).toEqual(['docs', 'a.txt']);
    expect(itemNames(screen.getByRole('menu', { name: 'Actions on 2 items' }))).toEqual(['Copy to other side', 'Permissions', 'Delete']);
  });

  it.each([{ key: 'ContextMenu' }, { key: 'F10', shiftKey: true }])('opens from the keyboard with $key', async (keys) => {
    await start();
    await fireEvent.click(row('b.txt'));
    await fireEvent.keyDown(row('b.txt'), keys);
    const menu = screen.getByRole('menu', { name: 'Actions on b.txt' });
    await fireEvent.keyDown(menu, { key: 'Escape' });
    expect(screen.queryByRole('menu')).not.toBeInTheDocument();
    expect(row('b.txt')).toHaveFocus();
  });
});

describe('Download', () => {
  const links = () => {
    const hrefs: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      hrefs.push(this.getAttribute('href')!);
    });
    return hrefs;
  };

  it('downloads one and then several files', async () => {
    await start();
    const hrefs = links();
    await fireEvent.click(row('a.txt'));
    await fireEvent.click(button('Download'));
    await waitFor(() => expect(hrefs).toHaveLength(1));
    expect(hrefs[0]).toContain(`${sftp}/file?path=%2Fsrv%2Fa.txt`);
    await fireEvent.click(row('b.txt'), { ctrlKey: true });
    await fireEvent.click(button('Download'));
    await waitFor(() => expect(hrefs).toHaveLength(3), { timeout: 3000 });
    expect(hrefs[2]).toContain('b.txt');
  });

  it('saves through the app on the desktop, one after another', async () => {
    const { server } = await start({ desktop: true });
    await fireEvent.click(row('a.txt'));
    await fireEvent.click(row('b.txt'), { ctrlKey: true });
    await fireEvent.click(button('Download'));
    expect(await screen.findByText('Saved 2 files.')).toBeInTheDocument();
    expect(server.calls.filter((c) => c.path === '/api/desktop/save')).toHaveLength(2);
  });

  it('is disabled for a folder, and says why', async () => {
    await start();
    const hrefs = links();
    await fireEvent.click(row('docs'));
    expect(button('Download')).toHaveAttribute('aria-disabled', 'true');
    expect(button('Download')).toHaveAttribute('title', 'Folders cannot be downloaded. Select files only.');
    await fireEvent.click(button('Download'));
    expect(hrefs).toEqual([]);
  });

  it('is not offered for a folder of this computer', async () => {
    await start({ local: true });
    expect(within(bar()).queryByRole('button', { name: 'Download' })).not.toBeInTheDocument();
  });
});
