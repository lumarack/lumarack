import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { chooseItem, itemNames, openMenu } from '../menu.test-util';
import Workspace from '../workspace/Workspace.svelte';
import { guessFormat, parsePreview } from './api';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));

const ws = '/api/workspaces/w1';
const workspaces = (role: string): Reply => ({ status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', role }] } });
const folders: Reply = {
  status: 200,
  body: {
    folders: [
      { id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 },
      { id: 'f3', parentId: 'f1', name: 'DC1', sortOrder: 0 },
    ],
  },
};
const empty: Reply = { status: 200, body: { hosts: [], next: null } };
const hash = 'a'.repeat(64);

const hostile = '<img src=x onerror=alert(1)>';
const bidi = '‮evil​';

const preview = (over: Record<string, unknown> = {}) => ({
  folders_created: 1,
  hosts_created: 2,
  hosts_skipped: 1,
  endpoints: 3,
  error_count: 0,
  warning_count: 2,
  errors: [],
  warnings: [
    { line: 4, field: 'name', code: 'host_conflict' },
    { line: 9, field: 'IdentityFile', code: 'identity_file', ref: '~/.ssh/id_ed25519' },
  ],
  plan_hash: hash,
  ...over,
});

function routes(role: string, extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/session': { status: 200, body: operator },
    'GET /api/workspaces': workspaces(role),
    [`GET ${ws}/folders`]: folders,
    [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
    [`GET ${ws}/hosts?unfiled=true&limit=500`]: empty,
    ...extra,
  });
}

/** Renders the workspace with a signed-in client, so writes carry the session's CSRF token. */
async function start() {
  const api = new Api(() => {});
  await api.session();
  render(Workspace, { context: apiContext(api) });
  await screen.findByRole('treeitem', { name: 'Unfiled' });
}

const csv = (text = 'folder,host\n', name = 'hosts.csv') => new File([text], name, { type: 'text/csv' });

async function openImport(file = csv()) {
  await chooseItem('Add', 'Import hosts…');
  const dialog = await screen.findByRole('dialog', { name: 'Import into Client A' });
  await fireEvent.change(within(dialog).getByLabelText('File'), { target: { files: [file] } });
  return dialog;
}

/** The text of the preview's issue items. */
const items = (dialog: HTMLElement) => within(dialog).getAllByRole('listitem').map((li) => (li.textContent ?? '').replace(/\s+/g, ' '));
const hasItem = (dialog: HTMLElement, text: string) => items(dialog).some((t) => t.includes(text));

const previewPath = (q = 'format=csv&on_conflict=skip') => `POST ${ws}/import/preview?${q}`;
const applyPath = (q = `format=csv&on_conflict=skip&plan=${hash}`) => `POST ${ws}/import?${q}`;

beforeEach(() => history.replaceState(null, '', '/'));
afterEach(() => vi.unstubAllGlobals());

describe('roles', () => {
  it.each([
    ['viewer', false],
    ['operator', true],
    ['admin', true],
  ])('a %s may export; import shown: %s', async (role, canImport) => {
    routes(role as string);
    await start();
    expect(itemNames(await openMenu('Tools'))).toContain('Export workspace…');
    await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    expect(!!screen.queryByRole('button', { name: 'Add' })).toBe(canImport);
    if (canImport) {
      expect(itemNames(await openMenu('Add'))).toContain('Import hosts…');
      await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    }
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await screen.findByRole('option', { name: 'Export workspace Client A…' });
    expect(!!screen.queryByRole('option', { name: 'Import hosts into Client A…' })).toBe(canImport);
  });
});

describe('export', () => {
  it('downloads through a same-origin link for the chosen format', async () => {
    const server = routes('viewer');
    await start();
    await chooseItem('Tools', 'Export workspace…');
    const dialog = await screen.findByRole('dialog', { name: 'Export Client A' });
    const link = within(dialog).getByRole('link', { name: 'Download JSON' });
    expect(link).toHaveAttribute('href', `${ws}/export?format=json`);
    expect(link).toHaveAttribute('download');
    await fireEvent.click(within(dialog).getByLabelText('CSV'));
    expect(within(dialog).getByRole('link', { name: 'Download CSV' })).toHaveAttribute('href', `${ws}/export?format=csv`);
    // The browser follows the link itself; the page sends nothing.
    expect(server.calls.some((c) => c.path.includes('/export'))).toBe(false);
  });
});

describe('import', () => {
  it('previews before applying, sends the file as the body and the options in the query, and confirms with plan_hash', async () => {
    const server = routes('operator', {
      [previewPath('format=csv&on_conflict=fail&folder=f3')]: { status: 200, body: preview() },
      [applyPath(`format=csv&on_conflict=fail&folder=f3&plan=${hash}`)]: { status: 200, body: preview({ plan_hash: undefined }) },
    });
    await start();
    const file = csv('folder,host\nDC1,db-01\n');
    const dialog = await openImport(file);
    await fireEvent.change(within(dialog).getByLabelText('Into folder'), { target: { value: 'f3' } });
    await fireEvent.change(within(dialog).getByLabelText('When a host name exists already'), { target: { value: 'fail' } });
    // No import button before a preview.
    expect(within(dialog).queryByRole('button', { name: /^Import \d/ })).not.toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    const table = await within(dialog).findByRole('table');
    expect(within(table).getByRole('row', { name: 'Hosts to create 2' })).toBeInTheDocument();
    expect(hasItem(dialog, 'Line 4 · name: A host with this name already exists; it is skipped.')).toBe(true);
    expect(within(dialog).getByText('~/.ssh/id_ed25519')).toBeInTheDocument();
    expect(server.writes()).toHaveLength(1);

    await fireEvent.click(within(dialog).getByRole('button', { name: 'Import 2 hosts' }));
    expect(await within(dialog).findByText(/Imported 2 hosts and 1 folder; 1 existing host was skipped\./)).toHaveAttribute('role', 'status');
    const writes = server.writes();
    expect(writes).toHaveLength(2);
    for (const w of writes) {
      const headers = new Headers(w.init.headers);
      expect(headers.get('X-CSRF-Token')).toBe('csrf-operator');
      expect(headers.get('Content-Type')).toBe('application/octet-stream');
      expect(w.init.body).toBe(file);
      expect(w.init.method).toBe('POST');
      // Only the options: no file name or content in the URL.
      expect(new URL(w.path, location.href).searchParams.size).toBe(w === writes[0] ? 3 : 4);
      expect(w.path).not.toContain('db-01');
      expect(w.path).not.toContain('hosts.csv');
    }
    // The tree is read again after the import.
    await waitFor(() => expect(server.calls.filter((c) => c.path === `${ws}/folders`).length).toBeGreaterThan(1));
  });

  it('renders hostile preview strings as cut, literal text', async () => {
    const longRef = `${hostile}${bidi}${'A'.repeat(10 * 1024)}`;
    routes('operator', {
      [previewPath('format=ssh_config&on_conflict=skip')]: {
        status: 200,
        body: preview({
          error_count: 1,
          errors: [{ line: 2, field: hostile, code: '<b>x</b>' }],
          warnings: [{ line: 3, field: 'IdentityFile', code: 'identity_file', ref: longRef }],
          warning_count: 1,
        }),
      },
    });
    await start();
    const dialog = await openImport(csv('Host x\n', 'config'));
    expect(within(dialog).getByLabelText<HTMLSelectElement>('Format').value).toBe('ssh_config');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    await within(dialog).findByRole('table');
    expect(dialog.querySelector('img, b, script')).toBeNull();
    // The field shows literally (cut to 32 characters); the unknown code gets the app's own words.
    expect(hasItem(dialog, `Line 2 · ${hostile}`)).toBe(true);
    expect(hasItem(dialog, 'The entry has a problem the app cannot describe.')).toBe(true);
    const ref = dialog.querySelector('.ref')!.textContent!;
    expect(ref.startsWith(hostile)).toBe(true);
    expect([...ref]).toHaveLength(256);
    expect(ref).not.toMatch(/[‮​]/);
    // Errors block the import.
    expect(within(dialog).getByRole('button', { name: 'Import 2 hosts' })).toHaveAttribute('aria-disabled', 'true');
  });

  it('asks for a new preview when the workspace changed, and shows the errors of a refused apply', async () => {
    const server = routes('operator', {
      [previewPath()]: { status: 200, body: preview() },
      [applyPath()]: [
        { status: 409, body: { error: 'The workspace or file changed since the preview. Preview again.', code: 'changed' } },
        {
          status: 422,
          body: { ...preview({ plan_hash: undefined, error_count: 1, errors: [{ line: 7, field: 'address', code: 'invalid_address' }] }), error: 'The file has errors; nothing was imported.', code: 'invalid' },
        },
      ],
    });
    await start();
    const dialog = await openImport();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    await fireEvent.click(await within(dialog).findByRole('button', { name: 'Import 2 hosts' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Preview again.');
    expect(within(dialog).queryByRole('table')).not.toBeInTheDocument();

    await fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    await fireEvent.click(await within(dialog).findByRole('button', { name: 'Import 2 hosts' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('nothing was imported');
    expect(hasItem(dialog, 'The address is not a valid IP address or DNS name.')).toBe(true);
    expect(within(dialog).getByText('Line 7 · address')).toBeInTheDocument();
    expect(server.writes()).toHaveLength(4);
  });

  it('drops a preview when an option changes, and refuses a file over 4 MiB before sending it', async () => {
    const server = routes('operator', { [previewPath()]: { status: 200, body: preview() } });
    await start();
    const dialog = await openImport();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    await within(dialog).findByRole('table');
    await fireEvent.change(within(dialog).getByLabelText('Format'), { target: { value: 'json' } });
    expect(within(dialog).queryByRole('table')).not.toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Preview' })).toBeInTheDocument();

    const big = new File([new Uint8Array((4 << 20) + 1)], 'big.csv');
    await fireEvent.change(within(dialog).getByLabelText('File'), { target: { files: [big] } });
    expect(within(dialog).getByText(/an import takes at most 4 MiB/)).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Preview' }));
    expect(server.writes()).toHaveLength(1);
  });
});

describe('parsePreview', () => {
  it('refuses malformed bodies and drops malformed issues and hashes', () => {
    expect(parsePreview(null)).toBeNull();
    expect(parsePreview({ ...preview(), hosts_created: -1 })).toBeNull();
    expect(parsePreview({ ...preview(), errors: 'x' })).toBeNull();
    const p = parsePreview({ ...preview(), plan_hash: 'not-a-hash', warnings: [{ line: 'x', code: 'a' }, { line: 1, code: 'keyword_ignored', field: 7 }] })!;
    expect(p.planHash).toBe('');
    expect(p.warnings).toEqual([{ line: 1, field: '', code: 'keyword_ignored', ref: '' }]);
    const many = parsePreview({ ...preview(), warnings: Array.from({ length: 500 }, () => ({ line: 1, code: 'keyword_ignored' })) })!;
    expect(many.warnings).toHaveLength(200);
  });
});

describe('import formats and keeping both (R0.10)', () => {
  it('guesses a PuTTY or MobaXterm file from its name', () => {
    expect(guessFormat('putty.reg')).toBe('putty');
    expect(guessFormat('All.mxtsessions')).toBe('mobaxterm');
    expect(guessFormat('config')).toBe('ssh_config');
  });

  it('reads how many hosts are added under a new name', () => {
    const body = {
      folders_created: 0, hosts_created: 1, hosts_skipped: 0, hosts_copied: 1, endpoints: 1, error_count: 0,
      warning_count: 1, errors: [], warnings: [{ line: 2, field: 'name', code: 'host_copied', ref: 'web (copy)' }],
    };
    expect(parsePreview(body)).toMatchObject({ hostsCopied: 1, warnings: [{ ref: 'web (copy)' }] });
  });
});
