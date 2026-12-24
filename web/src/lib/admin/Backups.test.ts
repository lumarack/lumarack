import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import Admin from './Admin.svelte';

const dbName = 'lumarack-20261205T101500Z-v0012.db';
const preName = 'pre-migrate-v0011-to-v0012-20261204T090000Z.db';
const lrbk = 'lumarack-20261205T111500Z-v0012.lrbk';
const entry = (name: string, kind: string, reason = 'manual') => ({ name, kind, reason, size: 2048, created_at: '2026-12-05T11:15:00Z' });
const list = (...backups: unknown[]): Reply => ({ status: 200, body: { backups } });

const passphrase = 'correct horse battery staple';

async function start(instanceAdmin = true) {
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([
    ...apiContext(api),
    ...shellContext({ logout: () => {}, instanceAdmin: () => instanceAdmin }),
  ]);
  return render(Admin, { context });
}

const type = (label: string, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
const value = (label: string) => screen.getByLabelText<HTMLInputElement>(label).value;
const createEncrypted = () => screen.getByRole('button', { name: 'Create encrypted backup' });

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('admin page', () => {
  it('shows no Backups section to a non-admin and reads no backup route', async () => {
    const server = fakeServer({ 'GET /api/session': { status: 200, body: operator } });
    await start(false);
    expect(screen.getByText('Only instance admins can use this page.')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Backups' })).not.toBeInTheDocument();
    expect(server.calls.some((c) => c.path.startsWith('/api/admin/'))).toBe(false);
  });
});

describe('backups', () => {
  it('lists backups and links only encrypted ones, through the authenticated route', async () => {
    fakeServer({
      'GET /api/session': { status: 200, body: admin },
      'GET /api/admin/backups': list(
        entry(dbName, 'db'),
        entry(preName, 'db', 'pre_migration'),
        entry(lrbk, 'encrypted'),
        entry('../../etc/passwd.lrbk', 'encrypted'),
        entry(dbName.replace('.db', '.lrbk'), 'db'),
      ),
    });
    await start();
    const table = await screen.findByRole('table');
    const rows = within(table).getAllByRole('row').slice(1);
    // The path-like name and the .lrbk name of kind db are dropped.
    expect(rows).toHaveLength(3);
    const links = within(table).getAllByRole('link');
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute('href', `/api/admin/backups/${lrbk}`);
    expect(links[0]).toHaveAttribute('download');
    for (const name of [dbName, preName]) {
      const row = within(table).getByText(name).closest('tr')!;
      expect(within(row).queryByRole('link')).not.toBeInTheDocument();
    }
    expect(within(table).getByText('Before an upgrade')).toBeInTheDocument();
  });

  it('creates a database backup with the CSRF token', async () => {
    const server = fakeServer({
      'GET /api/session': { status: 200, body: admin },
      'GET /api/admin/backups': [list(), list(entry(dbName, 'db'))],
      'POST /api/admin/backups': { status: 201, body: entry(dbName, 'db') },
    });
    await start();
    await screen.findByText('No backups yet.');
    await fireEvent.click(screen.getByRole('button', { name: 'Create database backup' }));
    expect(await screen.findByText(`Created ${dbName}.`)).toBeInTheDocument();
    expect(server.bodyOf('POST', '/api/admin/backups')).toEqual({ kind: 'db' });
    expect(new Headers(server.writes()[0].init.headers).get('X-CSRF-Token')).toBe('csrf-admin');
    expect(await screen.findByRole('table')).toHaveTextContent(dbName);
  });

  it('enables the encrypted backup only for matching passphrases of 16 characters or more', async () => {
    fakeServer({ 'GET /api/session': { status: 200, body: admin }, 'GET /api/admin/backups': list() });
    await start();
    await screen.findByText('No backups yet.');
    expect(screen.getByText(/Without this passphrase the backup cannot be restored/)).toBeInTheDocument();
    expect(createEncrypted()).toBeDisabled();
    await type('Export passphrase', '15 characters!!');
    await type('Export passphrase again', '15 characters!!');
    expect(createEncrypted()).toBeDisabled();
    expect(screen.getByText('Use at least 16 characters (15 so far).')).toBeInTheDocument();
    await type('Export passphrase', passphrase);
    await type('Export passphrase again', `${passphrase}x`);
    expect(createEncrypted()).toBeDisabled();
    expect(screen.getByText('The passphrases do not match.')).toBeInTheDocument();
    await type('Export passphrase again', passphrase);
    expect(createEncrypted()).toBeEnabled();
    // 513 two-byte characters pass the count but not the 1,024-byte bound.
    await type('Export passphrase', 'é'.repeat(513));
    await type('Export passphrase again', 'é'.repeat(513));
    expect(createEncrypted()).toBeDisabled();
  });

  it('sends the passphrase once, clears it after use, and never stores or logs it', async () => {
    const logs = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) => vi.spyOn(console, m));
    const server = fakeServer({
      'GET /api/session': { status: 200, body: admin },
      'GET /api/admin/backups': [list(), list(entry(lrbk, 'encrypted'))],
      'GET /api/admin/users': { status: 200, body: { users: [] } },
      'GET /api/admin/password-login': { status: 200, body: { mode: 'all' } },
      'GET /api/admin/workspaces': { status: 200, body: { workspaces: [] } },
      'GET /api/auth/oidc/providers': { status: 200, body: { providers: [] } },
      'GET /api/auth/directory': { status: 200, body: { enabled: false, name: '' } },
      'GET /api/admin/directory': { status: 200, body: { enabled: false, name: '', kind: '', servers: null, tls: '', ca: '', bind: '', bindDn: '', upnSuffix: '', baseDn: '', userFilter: '', loginAttr: '', groupBase: '', provision: false, maxFailures: 0, configured: false, hasSecret: false, check: null } },
      'GET /api/admin/group-mappings': { status: 200, body: { mappings: [], providers: [] } },
      'GET /api/workspaces': { status: 200, body: { workspaces: [] } },
      'GET /api/vault/recovery-key': { status: 200, body: { exists: false } },
      'POST /api/admin/backups': [
        { status: 423, body: { error: 'Unseal the vault before creating an encrypted backup.', code: 'sealed' } },
        { status: 201, body: entry(lrbk, 'encrypted') },
      ],
    });
    await start();
    await screen.findByText('No backups yet.');
    for (const attempt of [0, 1]) {
      await type('Export passphrase', passphrase);
      await type('Export passphrase again', passphrase);
      await fireEvent.click(createEncrypted());
      // Cleared as the request is sent, refused or not.
      expect(value('Export passphrase')).toBe('');
      expect(value('Export passphrase again')).toBe('');
      if (attempt === 0) expect(await screen.findByRole('alert')).toHaveTextContent('Unseal the vault');
    }
    expect(await screen.findByRole('link', { name: `Download ${lrbk}` })).toBeInTheDocument();
    const posts = server.writes();
    expect(posts).toHaveLength(2);
    for (const p of posts) {
      expect(p.path).toBe('/api/admin/backups');
      expect(JSON.parse(String(p.init.body))).toEqual({ kind: 'encrypted', passphrase });
      expect(new Headers(p.init.headers).get('X-CSRF-Token')).toBe('csrf-admin');
    }
    // Nowhere else: not in a URL, storage, a log or the page.
    expect(server.calls.some((c) => c.path.includes('horse'))).toBe(false);
    expect(JSON.stringify({ ...localStorage })).not.toContain('horse');
    expect(JSON.stringify({ ...sessionStorage })).not.toContain('horse');
    for (const spy of logs) expect(JSON.stringify(spy.mock.calls)).not.toContain('horse');
    expect(document.body.innerHTML).not.toContain('horse');
    await waitFor(() => expect(location.href).not.toContain('horse'));
  });

  const need = (method: string, more = {}): Reply => ({
    status: 403,
    body: { error: 'Confirm that it is you first.', code: 'confirm_required', method, ...more },
  });

  async function submit(...replies: Reply[]) {
    const server = fakeServer({
      'GET /api/session': { status: 200, body: admin },
      'GET /api/admin/backups': [list(), list(entry(lrbk, 'encrypted'))],
      'POST /api/admin/backups': replies,
      'POST /api/confirm/provider': { status: 500, body: { error: 'No.' } },
    });
    await start();
    await screen.findByText('No backups yet.');
    await type('Export passphrase', passphrase);
    await type('Export passphrase again', passphrase);
    await fireEvent.click(createEncrypted());
    return { server, dialog: await screen.findByRole('dialog') };
  }
  const bodies = (server: ReturnType<typeof fakeServer>) => server.writes().map((w) => JSON.parse(String(w.init.body)));

  it('asks who the user is and sends the backup again with the proof', async () => {
    const { server, dialog } = await submit(
      need('password_code'),
      { status: 403, body: { error: 'The code is wrong.', code: 'wrong_code' } },
      { status: 201, body: entry(lrbk, 'encrypted') },
    );
    expect(document.body.innerHTML).not.toContain('horse');
    for (const code of ['000000', '123456']) {
      await type('Your password', 'login-secret');
      await type('Code or recovery code', code);
      await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm and create' }));
      expect(value('Your password')).toBe('');
      if (code === '000000') {
        expect(await within(dialog).findByRole('alert')).toHaveTextContent('The code is wrong.');
        await waitFor(() => expect(screen.getByLabelText('Code or recovery code')).toHaveFocus());
      }
    }
    expect(await screen.findByText(`Created ${lrbk}.`)).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    const sent = { kind: 'encrypted', passphrase };
    expect(bodies(server)).toEqual([
      sent,
      { ...sent, confirm: { password: 'login-secret', code: '000000' } },
      { ...sent, confirm: { password: 'login-secret', code: '123456' } },
    ]);
  });

  it('forgets the export passphrase when the confirmation is cancelled', async () => {
    const { server, dialog } = await submit(need('passphrase'));
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(value('Export passphrase')).toBe('');
    expect(createEncrypted()).toBeDisabled();
    expect(server.writes()).toHaveLength(1);
  });

  it('closes the confirmation when the backup itself is refused', async () => {
    const { dialog } = await submit(need('password'), {
      status: 429,
      body: { error: 'A backup was tried less than a minute ago. Try again shortly.', code: 'too_soon' },
    });
    await type('Your password', 'login-secret');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm and create' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    const section = screen.getByRole('region', { name: 'Backups' });
    expect(within(section).getByRole('alert')).toHaveTextContent(/try again/i);
  });

  it('says that a backup may still be running when the request ran out of time', async () => {
    const { dialog } = await submit(need('password'), { status: 503, body: { error: 'The request took too long.' } });
    await type('Your password', 'login-secret');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm and create' }));
    expect(await screen.findByText(/may still be running/)).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(await screen.findByRole('link', { name: `Download ${lrbk}` })).toBeInTheDocument();
  });

  it('tells the sign-in provider that a backup is confirmed', async () => {
    const { server, dialog } = await submit(need('provider', { provider: 'corp', providerName: 'Corp SSO' }));
    expect(dialog).toHaveTextContent('comes back to Administration');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm at Corp SSO' }));
    await waitFor(() => expect(server.bodyOf('POST', '/api/confirm/provider')).toEqual({ for: 'backup' }));
  });
});
