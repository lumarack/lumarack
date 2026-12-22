import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import Admin from './Admin.svelte';

const local = {
  user: { id: 'u-local', username: 'local', instanceAdmin: true },
  expiresAt: '2026-12-01T12:00:00Z',
  passwordChangeRequired: false,
  csrfToken: 'csrf-local',
};
const status = (over: Record<string, unknown> = {}): Reply => ({
  status: 200,
  body: { setupRequired: false, keychainAvailable: true, keychainEnabled: false, vault: 'unsealed', ...over },
});
const noBackups: Reply = { status: 200, body: { backups: [] } };

async function start(desktop: boolean) {
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([
    ...apiContext(api),
    ...shellContext({ logout: () => {}, instanceAdmin: () => true, desktop: () => desktop }),
  ]);
  return render(Admin, { context });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

/** The page's text must name Windows only beside the Linux keychain. */
function expectNoWindowsOnlyWording() {
  const text = document.body.textContent!.replace(/\s+/g, ' ');
  expect(text.replaceAll('Windows Credential Manager, or the Secret Service on Linux', '')).not.toContain('Windows');
  for (const el of document.querySelectorAll('[aria-label]')) expect(el.getAttribute('aria-label')).not.toContain('Windows');
}

describe('unlock with the system keychain', () => {
  it.each([
    ['off', {}, /Off\. The vault asks/],
    ['on', { keychainEnabled: true }, /^On\./],
    ['unavailable', { keychainAvailable: false }, /No system keychain is available/],
  ])('has no Windows-only wording when %s', async (_state, over, shown) => {
    fakeServer({ 'GET /api/session': { status: 200, body: local }, 'GET /api/admin/backups': noBackups, 'GET /api/desktop': status(over) });
    await start(true);
    await screen.findByText(shown);
    expect(screen.getByRole('heading', { name: 'Unlock with the system keychain' })).toBeInTheDocument();
    expectNoWindowsOnlyWording();
  });

  it('is not on the web admin page', async () => {
    const srv = fakeServer({ 'GET /api/session': { status: 200, body: local }, 'GET /api/admin/backups': noBackups });
    await start(false);
    await screen.findByRole('heading', { name: 'Backups' });
    expect(screen.queryByRole('heading', { name: 'Unlock with the system keychain' })).not.toBeInTheDocument();
    expect(srv.calls.some((c) => c.path === '/api/desktop')).toBe(false);
  });

  it('turns on with the passphrase, which is cleared', async () => {
    const srv = fakeServer({
      'GET /api/session': { status: 200, body: local },
      'GET /api/admin/backups': noBackups,
      'GET /api/desktop': [status(), status({ keychainEnabled: true })],
      'PUT /api/desktop/keychain': { status: 204 },
    });
    await start(true);
    await screen.findByText(/Off\. The vault asks/);
    await fireEvent.input(screen.getAllByLabelText('Vault passphrase')[0], { target: { value: 'correct horse battery' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Turn on' }));
    expect(await screen.findByText(/^On\./)).toBeInTheDocument();
    expect(srv.bodyOf('PUT', '/api/desktop/keychain')).toEqual({ enabled: true, passphrase: 'correct horse battery' });
    expect(new Headers(srv.writes()[0].init.headers).get('X-CSRF-Token')).toBe('csrf-local');
  });

  it('turns off without the passphrase', async () => {
    const srv = fakeServer({
      'GET /api/session': { status: 200, body: local },
      'GET /api/admin/backups': noBackups,
      'GET /api/desktop': [status({ keychainEnabled: true }), status()],
      'PUT /api/desktop/keychain': { status: 204 },
    });
    await start(true);
    await fireEvent.click(await screen.findByRole('button', { name: 'Turn off' }));
    await waitFor(() => expect(srv.bodyOf('PUT', '/api/desktop/keychain')).toEqual({ enabled: false, passphrase: '' }));
    expect(await screen.findByText(/Off\. The vault asks/)).toBeInTheDocument();
  });

  it('shows a wrong passphrase and needs an unsealed vault', async () => {
    fakeServer({
      'GET /api/session': { status: 200, body: local },
      'GET /api/admin/backups': noBackups,
      'GET /api/desktop': [status(), status({ vault: 'sealed' })],
      'PUT /api/desktop/keychain': { status: 400, body: { error: 'The unseal passphrase is wrong.' } },
    });
    await start(true);
    await screen.findByText(/Off\. The vault asks/);
    await fireEvent.input(screen.getAllByLabelText('Vault passphrase')[0], { target: { value: 'wrong one here' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Turn on' }));
    expect(await screen.findByText('The unseal passphrase is wrong.')).toBeInTheDocument();
    expect(await screen.findByText('Unseal the vault first.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Turn on' })).toBeDisabled();
  });
});
