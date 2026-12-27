import { createEvent, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import Workspace from '../workspace/Workspace.svelte';
import { FakeSocket, stubSockets } from './fake-socket.test-util';
import { crumbs, formatSize, parentOf } from './files';

const nav = vi.hoisted(() => ({ replaceState: vi.fn(), pushState: vi.fn() }));
vi.mock('$app/navigation', () => nav);
vi.mock('./xterm', () => ({
  webglSupported: () => true,
  createXterm: async () => ({
    write() {},
    onData() {},
    onBinary() {},
    setOptions() {},
    onBell() {},
    selection: () => '',
    search: () => [],
    showMatch() {},
    onLink() {},
    onLineFeed() {},
    onDirectory() {},
    altScreen: () => false,
    mark: () => null,
    onKey() {},
    onResize() {},
    onLost() {},
    fit() {},
    focus() {},
    paste() {},
    dispose() {},
    setHighlightRules() {},
    setHighlighting() {},
    cols: 80,
    rows: 24,
  }),
}));

/** A stand-in for XMLHttpRequest that lets a test play the server's side of an upload. */
class FakeXHR {
  static all: FakeXHR[] = [];
  method = '';
  url = '';
  headers: Record<string, string> = {};
  body: unknown;
  status = 0;
  responseText = '';
  aborted = false;
  upload: { onprogress: ((e: { loaded: number; total: number; lengthComputable: boolean }) => void) | null } = { onprogress: null };
  onload: (() => void) | null = null;
  onerror: (() => void) | null = null;
  ontimeout: (() => void) | null = null;
  onabort: (() => void) | null = null;
  constructor() {
    FakeXHR.all.push(this);
  }
  open(method: string, url: string) {
    this.method = method;
    this.url = url;
  }
  setRequestHeader(k: string, v: string) {
    this.headers[k] = v;
  }
  send(body: unknown) {
    this.body = body;
  }
  abort() {
    this.aborted = true;
    this.onabort?.();
  }
  getResponseHeader(k: string) {
    return k === 'Content-Type' ? 'application/json' : null;
  }
  progress(loaded: number, total: number) {
    this.upload.onprogress?.({ loaded, total, lengthComputable: true });
  }
  answer(status: number, body: unknown) {
    this.status = status;
    this.responseText = JSON.stringify(body);
    this.onload?.();
  }
}

const ws = '/api/workspaces/w1';
const list = `POST ${ws}/hosts/h1/endpoints/e1/sftp/list`;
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
const hostRow = { id: 'h1', folderId: 'f1', name: 'db-01', environment: { value: 'prod', source: 'folder' }, tags: { own: [], inherited: { value: [], source: 'default' } } };

const entry = (name: string, kind: string, extra: object = {}) => ({ name, kind, size: 2048, mode: '-rw-r--r--', modified: '2026-11-30T10:00:00Z', ...extra });
const home: Reply = {
  status: 200,
  body: {
    path: '/home/oper',
    home: '/home/oper',
    truncated: false,
    entries: [
      entry('docs', 'dir', { mode: 'drwxr-xr-x' }),
      entry('etc', 'link', { target: '/private/etc', target_kind: 'dir' }),
      entry('<b>x</b>.html', 'file'),
      entry('bad?name', 'file', { unsafe: true }),
      entry('pipe', 'other'),
    ],
  },
};
const etc: Reply = { status: 200, body: { path: '/private/etc', home: '/home/oper', truncated: true, entries: [entry('hosts', 'file')] } };

let routes: Record<string, Reply | Reply[]> = {};
let unauthorized = vi.fn();

async function start(role = 'operator', listReplies: Reply[] = [home], env = 'prod') {
  history.replaceState(null, '', '/?w=w1&host=h1');
  const server = fakeServer((routes = {
    'GET /api/session': { status: 200, body: operator },
    'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', color: '', role }] } },
    [`GET ${ws}/folders`]: { status: 200, body: { folders: [{ id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 }] } },
    [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
    [`GET ${ws}/hosts?folder=f1&limit=500`]: { status: 200, body: { hosts: [hostRow], next: null } },
    [`GET ${ws}/hosts?unfiled=true&limit=500`]: { status: 200, body: { hosts: [], next: null } },
    [`GET ${ws}/hosts/h1`]: {
      status: 200,
      body: { host: { ...hostRow, notes: '' }, endpoints: [{ id: 'e1', hostId: 'h1', kind: 'ssh', address: '10.0.0.5', port: 22, driver: '' }] },
    },
    [`GET ${ws}/hosts/h1/settings`]: settings(env),
    [`GET ${ws}/hosts/h1/endpoints/e1/host-key`]: {
      status: 200,
      body: { hostId: 'h1', hostName: 'db-01', endpointId: 'e1', address: '10.0.0.5', port: 22, state: 'none', pinned: null, pending: null, sshProfile: null, sshUser: '', jumpChain: [], jumpChainRefused: false, chainChanged: false },
    },
    [list]: listReplies,
  }));
  unauthorized = vi.fn();
  const api = new Api(unauthorized);
  await api.session();
  render(Workspace, { context: apiContext(api) });
  await within(aside()).findByText('10.0.0.5:22');
  return server;
}

const aside = () => screen.getByRole('complementary', { name: 'Detail' });
const files = () => screen.getByRole('region', { name: 'Files on db-01' });
const bar = () => screen.getByRole('list', { name: 'Terminals' });

async function openFiles() {
  await fireEvent.click(within(aside()).getByRole('button', { name: 'Open files on 10.0.0.5:22' }));
  await within(files()).findByRole('grid');
}

/** Picks files in the pane's file input, as the Upload button's dialog would. */
async function pick(...names: string[]) {
  const input = files().querySelector<HTMLInputElement>('input[type=file]')!;
  const list = names.map((n) => new File(['data'], n));
  Object.defineProperty(input, 'files', { value: list, configurable: true });
  await fireEvent.change(input);
}

const dialog = () => screen.getByRole('dialog');
const asked = () => screen.findByRole('dialog');

beforeEach(() => {
  stubSockets();
  FakeXHR.all = [];
  vi.stubGlobal('XMLHttpRequest', FakeXHR);
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
});
afterEach(() => vi.unstubAllGlobals());

describe('files pane', () => {
  it('opens from the detail panel with the environment on the tab and the pane, and lists home', async () => {
    const server = await start();
    await openFiles();
    expect(server.bodyOf('POST', `${ws}/hosts/h1/endpoints/e1/sftp/list`)).toEqual({ path: '' });
    const tab = within(bar()).getByRole('listitem');
    expect(tab).toHaveClass('lr-tab--prod');
    expect(within(tab).getByText('prod')).toHaveClass('lr-env--prod');
    expect(within(tab).getByText('Files:')).toBeInTheDocument();
    expect(within(files()).getByText('prod')).toHaveClass('lr-env--prod');
    expect(files().querySelector('header')).toHaveClass('edge-prod');
    expect(within(files()).getByRole('textbox', { name: 'Path on db-01' })).toHaveValue('/home/oper');
    // Keyboard: the path field takes the focus, and every action is a real control.
    expect(document.activeElement).toBe(within(files()).getByRole('textbox', { name: 'Path on db-01' }));
    expect(FakeSocket.all).toHaveLength(0);
  });

  it('renders names as text, links with their target, and unsafe names without actions', async () => {
    await start();
    await openFiles();
    const pane = within(files());
    const link = pane.getByRole('link', { name: 'Download <b>x</b>.html' });
    expect(link.querySelector('b')).toBeNull();
    expect(link).toHaveTextContent('<b>x</b>.html');
    expect(link).toHaveAttribute('download', '');
    expect(link.getAttribute('href')).toBe(`${ws}/hosts/h1/endpoints/e1/sftp/file?path=%2Fhome%2Foper%2F%3Cb%3Ex%3C%2Fb%3E.html`);
    expect(pane.getByRole('button', { name: 'etc → /private/etc' })).toBeInTheDocument();
    const unsafe = pane.getByText('bad?name').closest('tr')!;
    expect(within(unsafe).queryByRole('button')).toBeNull();
    expect(within(unsafe).queryByRole('link')).toBeNull();
    expect(within(unsafe).getByText(/not safe to use/)).toBeInTheDocument();
    expect(within(pane.getByText('pipe').closest('tr')!).queryByRole('link')).toBeNull();
    expect(pane.queryByText(/more entries/)).toBeNull();
  });

  it('follows a link to the resolved path, navigates by breadcrumbs, Up and the path field', async () => {
    const server = await start('operator', [home, etc, home, etc, { status: 200, body: { ...etc.body as object, path: '/', truncated: false, entries: [] } }]);
    await openFiles();
    const pane = within(files());
    await fireEvent.click(pane.getByRole('button', { name: 'etc → /private/etc' }));
    await waitFor(() => expect(pane.getByRole('textbox', { name: 'Path on db-01' })).toHaveValue('/private/etc'));
    expect(server.bodyOf('POST', `${ws}/hosts/h1/endpoints/e1/sftp/list`)).toEqual({ path: '/home/oper/etc' });
    expect(pane.getByText(/more entries than the 10,000 shown/)).toBeInTheDocument();
    const crumbNav = within(pane.getByRole('navigation', { name: 'Path parts' }));
    expect(crumbNav.getAllByRole('button').map((b) => b.textContent)).toEqual(['/', 'private', 'etc']);
    expect(crumbNav.getByRole('button', { name: 'etc' })).toHaveAttribute('aria-current', 'location');

    await fireEvent.click(crumbNav.getByRole('button', { name: 'private' }));
    expect(server.bodyOf('POST', `${ws}/hosts/h1/endpoints/e1/sftp/list`)).toEqual({ path: '/private' });
    await waitFor(() => expect(pane.getByRole('textbox', { name: 'Path on db-01' })).toHaveValue('/home/oper'));

    const field = pane.getByRole('textbox', { name: 'Path on db-01' });
    await fireEvent.input(field, { target: { value: ' /private/etc ' } });
    await fireEvent.submit(field.closest('form')!);
    expect(server.bodyOf('POST', `${ws}/hosts/h1/endpoints/e1/sftp/list`)).toEqual({ path: '/private/etc' });
    await waitFor(() => expect(field).toHaveValue('/private/etc'));

    await fireEvent.click(pane.getByRole('button', { name: 'Up one directory' }));
    expect(server.bodyOf('POST', `${ws}/hosts/h1/endpoints/e1/sftp/list`)).toEqual({ path: '/private' });
    await waitFor(() => expect(field).toHaveValue('/'));
    expect(pane.getByRole('button', { name: 'Up one directory' })).toBeDisabled();
  });

  it('shows a refusal as text with the host key link and Retry', async () => {
    await start('operator', [
      { status: 409, body: { error: 'Not confirmed <b>key</b>', code: 'host_key_unconfirmed' } },
      home,
    ]);
    await fireEvent.click(within(aside()).getByRole('button', { name: 'Open files on 10.0.0.5:22' }));
    const alert = await within(files()).findByRole('alert');
    expect(alert).toHaveTextContent('Not confirmed <b>key</b>');
    expect(alert.querySelector('b')).toBeNull();
    await fireEvent.click(within(files()).getByRole('button', { name: 'Show host key' }));
    await waitFor(() => expect(document.activeElement).toBe(document.getElementById('hostkey-e1')));
    await fireEvent.click(within(files()).getByRole('button', { name: 'Retry' }));
    expect(await within(files()).findByRole('grid')).toBeInTheDocument();
    expect(within(files()).queryByRole('alert')).toBeNull();
  });

  it('gives a viewer no Open files action', async () => {
    await start('viewer');
    expect(within(aside()).queryByRole('button', { name: /Open files/ })).not.toBeInTheDocument();
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(await screen.findByRole('option', { name: /Switch to (light|dark) theme/ })).toBeInTheDocument();
    expect(screen.queryByRole('option', { name: /Open files/ })).not.toBeInTheDocument();
  });

  it('opens from the palette', async () => {
    await start('operator', [home], 'lab');
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await fireEvent.click(await screen.findByRole('option', { name: /Open files on db-01/ }));
    expect(await within(files()).findByRole('grid')).toBeInTheDocument();
    expect(within(bar()).getByRole('listitem')).toHaveClass('lr-tab--lab');
    expect(files().querySelector('header')).toHaveClass('edge-lab');
  });
});

describe('uploads', () => {
  it('on prod asks first naming host and path, streams with progress, CSRF and the raw type, then refreshes', async () => {
    const server = await start('operator', [home, home]);
    await openFiles();
    await pick('new.txt');
    await asked();
    expect(dialog()).toHaveTextContent('Upload to prod host db-01?');
    expect(dialog()).toHaveTextContent('/home/oper/new.txt on db-01');
    expect(FakeXHR.all).toHaveLength(0);
    await fireEvent.click(within(dialog()).getByRole('button', { name: 'Upload' }));

    await waitFor(() => expect(FakeXHR.all).toHaveLength(1));
    const x = FakeXHR.all[0];
    expect(x.method).toBe('PUT');
    expect(x.url).toBe(`${ws}/hosts/h1/endpoints/e1/sftp/file?dir=%2Fhome%2Foper&name=new.txt&overwrite=false&size=${(x.body as File).size}`);
    expect(x.headers).toEqual({ 'Content-Type': 'application/octet-stream', 'X-CSRF-Token': 'csrf-operator' });
    expect(x.body).toBeInstanceOf(File);
    x.progress(1, 4);
    const bar = await within(files()).findByRole('progressbar', { name: 'Upload of new.txt' });
    await waitFor(() => expect(bar).toHaveAttribute('value', '1'));
    expect(within(files()).getByText('25%')).toBeInTheDocument();
    const lists = server.calls.filter((c) => c.method === 'POST').length;
    x.answer(201, { path: '/home/oper/new.txt', size: 4 });
    await waitFor(() => expect(server.calls.filter((c) => c.method === 'POST')).toHaveLength(lists + 1));
    await waitFor(() => expect(within(files()).queryByRole('progressbar')).toBeNull());
  });

  it('skips a prod upload that is not confirmed', async () => {
    await start();
    await openFiles();
    await pick('new.txt');
    await asked();
    await fireEvent.click(within(dialog()).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(FakeXHR.all).toHaveLength(0);
  });

  it('asks before replacing an existing name, and cancels a running upload and the rest', async () => {
    await start('operator', [home], 'lab');
    await openFiles();
    await pick('<b>x</b>.html', 'second.txt');
    await asked();
    // No prod question on lab; the existing name asks, once for the batch.
    expect(dialog()).toHaveTextContent('<b>x</b>.html exists already');
    expect(dialog().querySelector('b')).toBeNull();
    for (const name of ['Skip', 'Keep both', 'Overwrite']) expect(within(dialog()).getByRole('button', { name })).toBeInTheDocument();
    await fireEvent.click(within(dialog()).getByRole('button', { name: 'Overwrite' }));
    await waitFor(() => expect(FakeXHR.all).toHaveLength(2));
    expect(FakeXHR.all[0].url).toContain('overwrite=true');
    expect(FakeXHR.all[1].url).toContain('name=second.txt&overwrite=false');
    await fireEvent.click(within(files()).getByRole('button', { name: 'Cancel all uploads' }));
    expect(FakeXHR.all[0].aborted).toBe(true);
    expect(FakeXHR.all[1].aborted).toBe(true);
    expect(await within(files()).findAllByText('The upload was cancelled.')).toHaveLength(2);
  });

  it('runs two uploads at once, keeps both under a new name, and retries a cancelled one', async () => {
    await start('operator', [home], 'lab');
    await openFiles();
    await pick('<b>x</b>.html', 'two.txt', 'three.txt');
    await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Keep both' }));
    await waitFor(() => expect(FakeXHR.all).toHaveLength(2));
    expect(new URL(FakeXHR.all[0].url, 'http://x').searchParams.get('name')).toBe('<b>x</b> (2).html');
    expect(FakeXHR.all[0].url).toContain('overwrite=false');
    FakeXHR.all[1].answer(201, {});
    await waitFor(() => expect(FakeXHR.all).toHaveLength(3));
    await fireEvent.click(within(files()).getByRole('button', { name: 'Cancel upload of three.txt' }));
    expect(FakeXHR.all[2].aborted).toBe(true);
    await fireEvent.click(await within(files()).findByRole('button', { name: 'Retry upload of three.txt' }));
    await waitFor(() => expect(FakeXHR.all).toHaveLength(4));
    expect(FakeXHR.all[3].url).toContain('name=three.txt');
    FakeXHR.all[3].answer(201, {});
    FakeXHR.all[0].answer(201, {});
    await within(files()).findByText('Saved as <b>x</b> (2).html.');
    await fireEvent.click(within(files()).getByRole('button', { name: 'Clear finished' }));
    await waitFor(() => expect(within(files()).queryByRole('region', { name: 'Transfers' })).toBeNull());
  });

  it('makes the folders of an uploaded folder, merging one that exists', async () => {
    const mkdir = `POST ${ws}/hosts/h1/endpoints/e1/sftp/mkdir`;
    const empty: Reply = { status: 200, body: { path: '/home/oper/docs', home: '/home/oper', truncated: false, entries: [] } };
    const server = await start('operator', [home, empty], 'lab');
    routes[mkdir] = [{ status: 409, body: { error: 'A file with that name exists.', code: 'exists' } }, { status: 204 }];
    await openFiles();
    const input = files().querySelector<HTMLInputElement>('input[webkitdirectory]')!;
    const file = new File(['d'], 'a.txt');
    Object.defineProperty(file, 'webkitRelativePath', { value: 'docs/new/a.txt' });
    Object.defineProperty(input, 'files', { value: [file], configurable: true });
    await fireEvent.change(input);
    await fireEvent.click(within(await screen.findByRole('dialog', { name: 'docs exists already' })).getByRole('button', { name: 'Skip' }));
    await waitFor(() => expect(FakeXHR.all).toHaveLength(1));
    expect(server.calls.filter((c) => c.path.endsWith('/mkdir')).map((c) => JSON.parse(String(c.init.body)))).toEqual([
      { path: '/home/oper', name: 'docs' },
      { path: '/home/oper/docs', name: 'new' },
    ]);
    expect(new URL(FakeXHR.all[0].url, 'http://x').searchParams.get('dir')).toBe('/home/oper/docs/new');
  });

  it('asks when the server finds the name exists, then sends overwrite; shows refusals as text', async () => {
    await start('operator', [home], 'lab');
    await openFiles();
    await pick('late.txt');
    await waitFor(() => expect(FakeXHR.all).toHaveLength(1));
    FakeXHR.all[0].answer(409, { error: 'A file with that name exists.', code: 'exists' });
    await fireEvent.click(await within(await screen.findByRole('dialog')).findByRole('button', { name: 'Overwrite' }));
    await waitFor(() => expect(FakeXHR.all).toHaveLength(2));
    expect(FakeXHR.all[1].url).toContain('name=late.txt&overwrite=true');
    FakeXHR.all[1].answer(400, { error: 'The path is not valid <i>x</i>.', code: 'bad_path' });
    const shown = await within(files()).findByText(/The path is not valid/);
    expect(shown).toHaveTextContent('The path is not valid <i>x</i>.');
    expect(shown.querySelector('i')).toBeNull();
    expect(within(files()).getByRole('button', { name: 'Retry upload of late.txt' })).toBeInTheDocument();
  });

  it('takes files dropped on the pane', async () => {
    await start('operator', [home], 'lab');
    await openFiles();
    const dataTransfer = { types: ['Files'], files: [new File(['d'], 'dropped.txt')], dropEffect: '' };
    const over = createEvent.dragOver(files(), { dataTransfer });
    await fireEvent(files(), over);
    expect(over.defaultPrevented).toBe(true);
    await fireEvent(files(), createEvent.drop(files(), { dataTransfer }));
    await waitFor(() => expect(FakeXHR.all).toHaveLength(1));
    expect(FakeXHR.all[0].url).toContain('name=dropped.txt');
  });
});

describe('files in splits', () => {
  it('splits a files pane with a terminal on the same host and closes by keyboard', async () => {
    await start('operator', [home], 'lab');
    await openFiles();
    await fireEvent.click(within(files()).getByRole('button', { name: 'Split right: terminal on db-01' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    expect(FakeSocket.all[0].url).toContain('/hosts/h1/endpoints/e1/terminal');
    const term = await screen.findByRole('region', { name: 'Terminal on db-01' });
    expect(term.querySelector('header')).toHaveClass('focused');
    expect(within(bar()).getAllByRole('listitem')).toHaveLength(1);
    // Alt+Shift+[ focuses the files pane, Alt+Shift+W closes it; the terminal stays.
    await fireEvent.keyDown(window, { code: 'BracketLeft', altKey: true, shiftKey: true });
    expect(files().querySelector('header')).toHaveClass('focused');
    await fireEvent.keyDown(window, { code: 'KeyW', altKey: true, shiftKey: true });
    expect(screen.queryByRole('region', { name: 'Files on db-01' })).toBeNull();
    expect(FakeSocket.all[0].closedWith).toBeUndefined();
  });
});

describe('path helpers', () => {
  it('splits paths and formats sizes', () => {
    expect(crumbs('/')).toEqual([{ name: '/', path: '/' }]);
    expect(crumbs('/a/b').map((c) => c.path)).toEqual(['/', '/a', '/a/b']);
    expect(parentOf('/a/b')).toBe('/a');
    expect(parentOf('/a')).toBe('/');
    expect(parentOf('/')).toBe('/');
    expect(formatSize(512)).toBe('512 B');
    expect(formatSize(1536)).toBe('1.5 KiB');
  });
});

describe('upload safety', () => {
  it('stops the upload and drops the rest when the pane closes', async () => {
    await start('operator', [home], 'lab');
    await openFiles();
    await pick('one.txt', 'two.txt', 'three.txt');
    await waitFor(() => expect(FakeXHR.all).toHaveLength(2));
    await fireEvent.click(within(bar()).getByRole('button', { name: 'Close files on db-01' }));
    expect(FakeXHR.all[0].aborted).toBe(true);
    expect(FakeXHR.all[1].aborted).toBe(true);
    await new Promise((r) => setTimeout(r, 0));
    expect(FakeXHR.all).toHaveLength(2);
  });

  it('asks on a host that became prod after the pane opened, and skips files over 2 GiB', async () => {
    await start('operator', [home], 'lab');
    await openFiles();
    routes[`GET ${ws}/hosts/h1/settings`] = settings('prod');
    const big = new File(['x'], 'big.iso');
    Object.defineProperty(big, 'size', { value: 2 * 1024 ** 3 + 1 });
    const input = files().querySelector<HTMLInputElement>('input[type=file]')!;
    Object.defineProperty(input, 'files', { value: [big, new File(['d'], 'small.txt')], configurable: true });
    await fireEvent.change(input);
    expect(await within(await screen.findByRole('dialog')).findByText(/small.txt will be written/)).toBeInTheDocument();
    expect(files().querySelector('header')).toHaveClass('edge-prod');
    expect(within(files()).getByText('big.iso is larger than 2 GiB and was not uploaded.')).toBeInTheDocument();
    expect(FakeXHR.all).toHaveLength(0);
  });

  it('returns to sign-in when an upload finds the session gone', async () => {
    await start('operator', [home], 'lab');
    await openFiles();
    await pick('a.txt');
    await waitFor(() => expect(FakeXHR.all).toHaveLength(1));
    FakeXHR.all[0].answer(401, { error: 'Log in to continue.', code: 'session_ended' });
    await waitFor(() => expect(unauthorized).toHaveBeenCalled());
  });
});
