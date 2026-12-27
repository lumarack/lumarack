import { createEvent, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import { freeName } from './files';
import FilesPane from './FilesPane.svelte';
import type { PaneHosts } from './pane-hosts';
import type { Pane } from './tabs.svelte';

const ws = '/api/workspaces/w1';
const sftp = (h: string) => `${ws}/hosts/${h}/endpoints/e-${h}/sftp`;
const jobs = `GET ${ws}/transfers`;
const unset = { value: null, source: 'default' };
const settings = (env: string): Reply => ({
  status: 200,
  body: {
    settings: {},
    resolved: {
      environment: { value: env, source: 'host' },
      ssh_credential_profile: { ...unset, name: null },
      bmc_credential_profile: { ...unset, name: null },
      jump_host: unset,
      ssh_user: unset,
      ssh_port: unset,
      terminal_font_size: unset,
      host_stats: unset,
      shell_prompt: unset,
      bmc_actions: unset,
      default_tags: unset,
    },
  },
});
const entry = (name: string, kind = 'file', size = 10, extra: object = {}) => ({
  name,
  kind,
  size,
  mode: kind === 'dir' ? 'drwxr-xr-x' : '-rw-r--r--',
  modified: '2026-11-30T10:00:00Z',
  ...extra,
});
const listing = (path: string, entries: object[]): Reply => ({ status: 200, body: { path, home: path, truncated: false, entries } });
const left = listing('/home/a', [entry('sub', 'dir'), entry('a.txt', 'file', 30), entry('b.txt', 'file', 20), entry('.env'), entry('bad?', 'file', 1, { unsafe: true })]);
const right = listing('/srv', [entry('a.txt')]);
const done: Reply = { status: 204 };
const job = (state: string, over: object = {}) => ({
  id: 'j1',
  state,
  info: { names: ['a.txt'], receive: false, host: 'h1', dir: '/home/a', peer_host: 'h2', peer_dir: '/srv' },
  files: 1,
  files_done: 0,
  bytes: 30,
  bytes_done: 10,
  skipped: 0,
  failed: 0,
  failures: [],
  ...over,
});

const hosts: PaneHosts = {
  load: async () => ({ hosts: [{ id: 'h2', name: 'web-02', environment: 'lab' }], complete: true }),
  target: async (id) => ({ workspace: 'w1', hostId: id, hostName: 'web-02', environment: 'lab', endpointId: `e-${id}`, endpoint: '10.0.0.2:22' }),
};

let routes: Record<string, Reply | Reply[]> = {};

async function start({ desktop = false, env = 'lab', more = {} as Record<string, Reply | Reply[]> } = {}) {
  const server = fakeServer(
    (routes = {
      'GET /api/session': { status: 200, body: operator },
      [`GET ${ws}/hosts/h1/settings`]: settings(env),
      [`GET ${ws}/hosts/h2/settings`]: settings('lab'),
      [`POST ${sftp('h1')}/list`]: left,
      [`POST ${sftp('h2')}/list`]: right,
      [jobs]: { status: 200, body: { transfers: [] } },
      ...more,
    }),
  );
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api)]);
  if (desktop) for (const [k, v] of shellContext({ logout: () => {}, instanceAdmin: () => true, desktop: () => true })) context.set(k, v);
  const pane: Pane = {
    id: 1,
    kind: 'sftp',
    generation: 0,
    disconnected: false,
    workspace: 'w1',
    hostId: 'h1',
    hostName: 'db-01',
    environment: env as 'lab',
    endpointId: 'e-h1',
    endpoint: '10.0.0.1:22',
  };
  render(FilesPane, { props: { pane, visible: true, onShowHostKey: () => {}, hosts }, context });
  await within(side('db-01')).findByRole('grid');
  return server;
}

const side = (name: string) => screen.getByRole('group', { name: `Files of ${name}` });
const row = (of: HTMLElement, name: string) => within(of).getByText(name).closest('tr')!;
const rowNames = (of: HTMLElement) => [...of.querySelectorAll('tbody tr .name-cell > :nth-child(2)')].map((e) => e.textContent);
/** Waits until a side has its listing: keys and buttons do nothing before. */
const listed = (of: HTMLElement) => waitFor(() => expect(within(of).getByRole('button', { name: 'New folder' })).toBeEnabled());
const key = (k: string, more: object = {}) => fireEvent.keyDown(document.activeElement!, { key: k, ...more });
const dialog = () => screen.findByRole('dialog');
const click = (of: HTMLElement, name: string | RegExp) => fireEvent.click(within(of).getByRole('button', { name }));
const posts = (server: { calls: { path: string; init: RequestInit }[] }, path: string) =>
  server.calls.filter((c) => c.path === path).map((c) => JSON.parse(String(c.init.body)));

async function second() {
  await fireEvent.click(screen.getByRole('button', { name: 'Second side' }));
  await click(screen.getByRole('group', { name: 'Second side' }), 'Choose a host…');
  await fireEvent.click(within(await dialog()).getByRole('radio', { name: /web-02/ }));
  await click(await dialog(), 'Open files');
  await within(await screen.findByRole('group', { name: 'Files of web-02' })).findByRole('grid');
}

beforeEach(() => vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} }));
afterEach(() => vi.unstubAllGlobals());

describe('the two sides', () => {
  it('is one-sided in a narrow pane, connects nothing until a host is picked, and shows each environment', async () => {
    const server = await start();
    expect(screen.queryByRole('group', { name: 'Second side' })).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Second side' }));
    const chooser = screen.getByRole('group', { name: 'Second side' });
    // The web shows nothing of this computer.
    expect(within(chooser).queryByRole('button', { name: 'Open a folder…' })).toBeNull();
    expect(chooser).not.toHaveTextContent('computer');
    expect(server.calls.some((c) => c.path.includes('/h2/') || c.path.includes('/desktop/'))).toBe(false);
    await click(chooser, 'Choose a host…');
    await fireEvent.click(within(await dialog()).getByRole('radio', { name: /web-02/ }));
    await click(await dialog(), 'Open files');
    const other = await screen.findByRole('group', { name: 'Files of web-02' });
    expect(within(other).getByText('lab')).toHaveClass('lr-env--lab');
    expect(within(side('db-01')).getByText('lab')).toHaveClass('lr-env--lab');
    await click(other, 'Close second side');
    expect(screen.queryByRole('group', { name: 'Files of web-02' })).toBeNull();
  });

  it('hides dot files until asked and sorts by name and size with folders first', async () => {
    await start();
    const own = side('db-01');
    expect(rowNames(own)).toEqual(['sub', 'a.txt', 'b.txt', 'bad?']);
    await click(own, /^Size/);
    expect(rowNames(own)).toEqual(['sub', 'bad?', 'b.txt', 'a.txt']);
    await click(own, /^Size/);
    expect(rowNames(own)).toEqual(['sub', 'a.txt', 'b.txt', 'bad?']);
    await fireEvent.click(within(own).getByRole('checkbox', { name: 'Show hidden files' }));
    expect(rowNames(own)).toContain('.env');
  });

  it('works by keyboard: moves, marks, opens, goes up, and gives an unsafe name no action', async () => {
    const server = await start();
    const own = side('db-01');
    row(own, 'sub').focus();
    await key('ArrowDown');
    expect(document.activeElement).toBe(row(own, 'a.txt'));
    await key(' ');
    await key('ArrowDown');
    await key(' ');
    expect(row(own, 'a.txt')).toHaveAttribute('aria-selected', 'true');
    expect(row(own, 'b.txt')).toHaveAttribute('aria-selected', 'true');
    await key('Delete');
    const d = await dialog();
    expect(d).toHaveTextContent('Delete 2 items on db-01?');
    await click(d, 'Cancel');
    await key('End');
    expect(document.activeElement).toBe(row(own, 'bad?'));
    await key(' ');
    expect(row(own, 'bad?')).toHaveAttribute('aria-selected', 'false');
    expect(row(own, 'bad?')).toHaveAttribute('draggable', 'false');
    await key('Home');
    await key('Enter');
    await waitFor(() => expect(posts(server, `${sftp('h1')}/list`).at(-1)).toEqual({ path: '/home/a/sub' }));
    await listed(own);
    row(own, 'sub').focus();
    await key('Backspace');
    await waitFor(() => expect(posts(server, `${sftp('h1')}/list`)).toHaveLength(3));
    expect(posts(server, `${sftp('h1')}/list`).at(-1)).toEqual({ path: '/home' });
  });
});

describe('changes on a host', () => {
  it('makes a folder, renames, sets permissions and deletes a folder with everything in it', async () => {
    const server = await start({
      more: {
        [`POST ${sftp('h1')}/mkdir`]: done,
        [`POST ${sftp('h1')}/rename`]: [{ status: 409, body: { error: 'A file with that name exists.', code: 'exists' } }, done],
        [`POST ${sftp('h1')}/chmod`]: done,
        [`POST ${sftp('h1')}/delete`]: done,
      },
    });
    const own = side('db-01');
    row(own, 'a.txt').focus();
    await key('F7');
    let d = await dialog();
    await fireEvent.input(within(d).getByLabelText('Folder name'), { target: { value: 'new' } });
    await fireEvent.submit(d.querySelector('form')!);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(posts(server, `${sftp('h1')}/mkdir`)).toEqual([{ path: '/home/a', name: 'new' }]);
    await listed(own);
    await waitFor(() => expect(document.activeElement?.closest('tbody')).not.toBeNull());

    row(own, 'a.txt').focus();
    await key('F2');
    d = await dialog();
    await fireEvent.input(within(d).getByLabelText('New name'), { target: { value: 'b.txt' } });
    await fireEvent.submit(d.querySelector('form')!);
    expect(await within(d).findByRole('alert')).toHaveTextContent('A file with that name exists.');
    await fireEvent.input(within(d).getByLabelText('New name'), { target: { value: 'c.txt' } });
    await fireEvent.submit(d.querySelector('form')!);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(posts(server, `${sftp('h1')}/rename`)[1]).toEqual({ path: '/home/a', name: 'a.txt', to: 'c.txt' });
    await listed(own);

    await fireEvent.click(row(own, 'b.txt'));
    await click(own, 'Permissions');
    d = await dialog();
    const mode = within(d).getByLabelText<HTMLInputElement>('Mode (octal)');
    expect(mode.value).toBe('644');
    await fireEvent.input(mode, { target: { value: '9' } });
    expect(within(d).getByRole('button', { name: 'Set permissions' })).toBeDisabled();
    await fireEvent.input(mode, { target: { value: '4750' } });
    await fireEvent.submit(d.querySelector('form')!);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(posts(server, `${sftp('h1')}/chmod`)).toEqual([{ path: '/home/a', name: 'b.txt', mode: 0o4750 }]);
    await listed(own);

    await fireEvent.click(row(own, 'sub'));
    await click(own, 'Delete');
    d = await dialog();
    expect(d).toHaveTextContent('The folder is deleted with everything in it.');
    await click(d, 'Delete sub');
    await waitFor(() => expect(posts(server, `${sftp('h1')}/delete`)).toEqual([{ path: '/home/a', name: 'sub', recursive: true }]));
  });

  it('edits a text file, keeps the typed text when it changed on the host, and keeps CRLF', async () => {
    const changed: Reply = { status: 409, body: { error: 'The file changed since it was opened. Open it again.', code: 'changed' } };
    const server = await start({
      more: {
        [`POST ${sftp('h1')}/text`]: [
          { status: 200, body: { content: 'one\r\ntwo\r\n', hash: 'h-1' } },
          { status: 200, body: { content: 'theirs\n', hash: 'h-3' } },
        ],
        [`PUT ${sftp('h1')}/text`]: [{ status: 200, body: { hash: 'h-2' } }, changed],
      },
    });
    const own = side('db-01');
    await fireEvent.click(row(own, 'a.txt'));
    await click(own, 'Edit');
    const d = await dialog();
    const area = await within(d).findByLabelText<HTMLTextAreaElement>('Text of a.txt');
    await waitFor(() => expect(area).toHaveFocus());
    await fireEvent.input(area, { target: { value: 'one\nTWO\n' } });
    await click(d, 'Save a.txt');
    await within(d).findByText('Saved.');
    const puts = () => server.calls.filter((c) => c.method === 'PUT').map((c) => JSON.parse(String(c.init.body)));
    expect(puts()[0]).toEqual({ path: '/home/a', name: 'a.txt', content: 'one\r\nTWO\r\n', hash: 'h-1' });

    await fireEvent.input(area, { target: { value: 'mine\n' } });
    await click(d, 'Save a.txt');
    expect(await within(d).findByRole('alert')).toHaveTextContent('Your text is still here');
    expect(puts()[1].hash).toBe('h-2');
    expect(area.value).toBe('mine\n');
    // Closing with unsaved text asks.
    await click(d, 'Close dialog');
    await click(d, 'Keep editing');
    await click(d, 'Reload from the host…');
    expect(area.value).toBe('mine\n');
    await click(d, 'Discard my text and reload');
    await waitFor(() => expect(area.value).toBe('theirs\n'));
  });
});

describe('copies between the sides', () => {
  const start202: Reply = { status: 202, body: job('queued') };

  it('asks what to do with a name that exists, shows progress, cancels and retries', async () => {
    const post = `POST ${sftp('h1')}/transfers`;
    const server = await start({ more: { [post]: start202, [`DELETE ${ws}/transfers/j1`]: done, [`DELETE ${ws}/transfers`]: done } });
    await second();
    routes[jobs] = { status: 200, body: { transfers: [job('running')] } };
    row(side('db-01'), 'a.txt').focus();
    await key('F5');
    const d = await dialog();
    expect(d).toHaveTextContent('a.txt exists already');
    await click(d, 'Keep both');
    await waitFor(() => expect(posts(server, `${sftp('h1')}/transfers`)).toHaveLength(1));
    const sent = { dir: '/home/a', names: ['a.txt'], peer: { host: 'h2', endpoint: 'e-h2', dir: '/srv' }, receive: false, conflict: 'keep_both' };
    expect(posts(server, `${sftp('h1')}/transfers`)[0]).toEqual(sent);
    const queue = await screen.findByRole('region', { name: 'Transfers' });
    expect(queue).toHaveTextContent('a.txt from db-01:/home/a to web-02:/srv');
    expect(await within(queue).findByRole('progressbar')).toHaveAttribute('value', '10');
    routes[jobs] = {
      status: 200,
      body: { transfers: [job('failed', { failed: 1, failures: [{ name: '<i>a</i>', code: 'owner' }], code: 'left_behind', left: 'a.txt.old' })] },
    };
    await click(queue, /^Cancel copy of/);
    expect(await within(queue).findByText('Failed')).toBeInTheDocument();
    expect(queue).toHaveTextContent('belongs to another user');
    expect(queue).toHaveTextContent('nothing was deleted. Its name: a.txt.old');
    expect(queue.querySelector('i')).toBeNull();
    await click(queue, /^Retry copy of/);
    await waitFor(() => expect(posts(server, `${sftp('h1')}/transfers`)).toHaveLength(2));
    expect(posts(server, `${sftp('h1')}/transfers`)[1]).toEqual(sent);
    await click(queue, 'Clear finished');
    await waitFor(() => expect(server.calls.some((c) => c.path === `${ws}/transfers` && c.init.method === 'DELETE')).toBe(true));
  });

  it('asks before a retry writes to a host that is prod by now', async () => {
    const post = `POST ${sftp('h1')}/transfers`;
    const server = await start({ more: { [post]: start202 } });
    await second();
    routes[jobs] = { status: 200, body: { transfers: [job('failed', { failed: 1 })] } };
    row(side('db-01'), 'a.txt').focus();
    await key('F5');
    await click(await dialog(), 'Keep both');
    const queue = await screen.findByRole('region', { name: 'Transfers' });
    routes[`GET ${ws}/hosts/h2/settings`] = settings('prod');
    await click(queue, /^Retry copy of/);
    const d = await dialog();
    expect(d).toHaveTextContent('Copy to prod host web-02?');
    expect(posts(server, `${sftp('h1')}/transfers`)).toHaveLength(1);
    await click(d, 'Copy');
    await waitFor(() => expect(posts(server, `${sftp('h1')}/transfers`)).toHaveLength(2));
  });

  it('copies towards the pane by drag and drop without overwriting, asking first on prod', async () => {
    const post = `POST ${sftp('h1')}/transfers`;
    const server = await start({
      env: 'prod',
      more: { [post]: start202, [`POST ${sftp('h2')}/list`]: listing('/srv', [entry('z.txt')]) },
    });
    await second();
    const other = side('web-02');
    const data = { types: ['application/x-lumarack-files'], setData() {}, dropEffect: '', effectAllowed: '' };
    await fireEvent.dragStart(row(other, 'z.txt'), { dataTransfer: data });
    const over = createEvent.dragOver(side('db-01'), { dataTransfer: data });
    await fireEvent(side('db-01'), over);
    expect(over.defaultPrevented).toBe(true);
    await fireEvent.drop(side('db-01'), { dataTransfer: data });
    const d = await dialog();
    expect(d).toHaveTextContent('Copy to prod host db-01?');
    await click(d, 'Copy');
    await waitFor(() => expect(posts(server, `${sftp('h1')}/transfers`)).toHaveLength(1));
    expect(posts(server, `${sftp('h1')}/transfers`)[0]).toEqual({
      dir: '/home/a',
      names: ['z.txt'],
      peer: { host: 'h2', endpoint: 'e-h2', dir: '/srv' },
      receive: true,
      conflict: 'skip',
    });
  });
});

describe('this computer (desktop)', () => {
  const folder = { id: 'f-1', name: 'Downloads', path: 'C:\\Users\\x\\Downloads' };
  const localList: Reply = {
    status: 200,
    body: { entries: [{ name: 'local.txt', kind: 'file', size: 1, modified: '2026-11-30T10:00:00Z' }, { name: 'h', kind: 'file', size: 1, modified: '2026-11-30T10:00:00Z', hidden: true }], truncated: false },
  };

  it('opens a folder only on a click, copies out of it, and saves a download through Go without a save picker', async () => {
    const post = `POST ${sftp('h1')}/transfers`;
    const server = await start({
      desktop: true,
      more: {
        'GET /api/desktop/files/folders': { status: 200, body: { folders: [] } },
        'POST /api/desktop/files/folders': [done, { status: 201, body: folder }],
        'POST /api/desktop/files/list': localList,
        [post]: { status: 202, body: job('queued') },
        'POST /api/desktop/save': [
          { status: 200, body: { saved: true, name: 'mine.txt' } },
          { status: 409, body: { error: 'The file is gone.' } },
        ],
      },
    });
    const own = side('db-01');
    expect(within(own).queryByRole('link', { name: /Download/ })).toBeNull();
    await click(own, 'Download a.txt');
    expect(await within(own).findByText('Saved as mine.txt.')).toHaveAttribute('role', 'status');
    expect(server.bodyOf('POST', '/api/desktop/save')).toEqual({ from: `${sftp('h1')}/file?path=%2Fhome%2Fa%2Fa.txt`, name: 'a.txt' });
    await click(own, 'Download a.txt');
    expect(await within(own).findByRole('alert')).toHaveTextContent('The file is gone.');
    await fireEvent.click(screen.getByRole('button', { name: 'Second side' }));
    const chooser = screen.getByRole('group', { name: 'Second side' });
    expect(server.calls.some((c) => c.path === '/api/desktop/files/folders' && c.init.method === 'POST')).toBe(false);
    // Nothing chosen changes nothing.
    await click(chooser, 'Open a folder…');
    await click(chooser, 'Open a folder…');
    const local = await screen.findByRole('group', { name: 'Folder Downloads on this computer' });
    await within(local).findByRole('grid');
    expect(rowNames(local)).toEqual(['local.txt']);
    expect(within(local).queryByRole('button', { name: 'Permissions' })).toBeNull();
    row(local, 'local.txt').focus();
    await key('F5');
    await waitFor(() => expect(posts(server, `${sftp('h1')}/transfers`)).toHaveLength(1));
    expect(posts(server, `${sftp('h1')}/transfers`)[0]).toEqual({
      dir: '/home/a',
      names: ['local.txt'],
      peer: { folder: 'f-1', dir: '' },
      receive: true,
      conflict: 'skip',
    });
  });
});

describe('keeping both', () => {
  it('names as the server does', () => {
    expect(freeName(new Set(['a.txt']), 'a.txt')).toBe('a (2).txt');
    expect(freeName(new Set(['.profile', '.profile (2)']), '.profile')).toBe('.profile (3)');
  });
});
