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
const desktop: Reply = { status: 200, body: { setupRequired: false, keychainAvailable: true, keychainEnabled: false, vault: 'unsealed' } };
const noBackups: Reply = { status: 200, body: { backups: [] } };
const status = (over: Record<string, unknown> = {}): Reply => ({
  status: 200,
  body: {
    supported: true,
    asked: true,
    enabled: false,
    prereleases: false,
    current: '1.1.0',
    latest: null,
    checkedAt: null,
    ...over,
  },
});

async function start(isDesktop: boolean) {
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([
    ...apiContext(api),
    ...shellContext({ logout: () => {}, instanceAdmin: () => true, desktop: () => isDesktop }),
  ]);
  return render(Admin, { context });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('updates setting', () => {
  it('is not on the web admin page', async () => {
    const srv = fakeServer({ 'GET /api/session': { status: 200, body: local }, 'GET /api/admin/backups': noBackups });
    await start(false);
    await screen.findByRole('heading', { name: 'Backups' });
    expect(screen.queryByRole('heading', { name: 'Updates' })).not.toBeInTheDocument();
    expect(srv.calls.some((c) => c.path === '/api/update')).toBe(false);
  });

  it('turns the check and prereleases on', async () => {
    const srv = fakeServer({
      'GET /api/session': { status: 200, body: local },
      'GET /api/admin/backups': noBackups,
      'GET /api/desktop': desktop,
      'GET /api/update': status(),
      'PUT /api/update': [status({ enabled: true }), status({ enabled: true, prereleases: true })],
    });
    await start(true);
    const check = await screen.findByRole('checkbox', { name: 'Check for updates once a day' });
    const pre = screen.getByRole('checkbox', { name: 'Include prereleases' });
    expect(check).not.toBeChecked();
    expect(pre).toBeDisabled();
    await fireEvent.click(check);
    await waitFor(() => expect(srv.bodyOf('PUT', '/api/update')).toEqual({ enabled: true, prereleases: false }));
    expect(await screen.findByText(/Not checked yet/)).toBeInTheDocument();
    await waitFor(() => expect(pre).toBeEnabled());
    await fireEvent.click(pre);
    await waitFor(() => expect(srv.bodyOf('PUT', '/api/update')).toEqual({ enabled: true, prereleases: true }));
  });

  it('shows the last result', async () => {
    fakeServer({
      'GET /api/session': { status: 200, body: local },
      'GET /api/admin/backups': noBackups,
      'GET /api/desktop': desktop,
      'GET /api/update': status({ enabled: true, latest: '1.2.0', checkedAt: new Date().toISOString() }),
    });
    await start(true);
    expect(await screen.findByText(/Lumarack 1\.2\.0 is available\. Last checked just now\./)).toBeInTheDocument();
  });

  it('says a source build does not check', async () => {
    fakeServer({
      'GET /api/session': { status: 200, body: local },
      'GET /api/admin/backups': noBackups,
      'GET /api/desktop': desktop,
      'GET /api/update': status({ supported: false, current: '' }),
    });
    await start(true);
    expect(await screen.findByText(/This build does not check for updates/)).toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: 'Check for updates once a day' })).not.toBeInTheDocument();
  });
});
