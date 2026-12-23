import { fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator } from '../fake-server.test-util';
import { settingKeys } from '../workspace/api';
import type { Profile } from './api';
import ProfileDialog from './ProfileDialog.svelte';

const ws = '/api/workspaces/w1';

afterEach(() => vi.unstubAllGlobals());

describe('ProfileDialog', () => {
  it('names the environment of the test host, and tries nothing once the password has changed (T157)', async () => {
    const unset = { value: null, source: 'default' };
    const server = fakeServer({
      'GET /api/session': { status: 200, body: operator },
      [`GET ${ws}/credential-profiles/p1/usage`]: {
        status: 200,
        body: { folders: [], hosts: [], folderTotal: 0, hostTotal: 1, loginHosts: [{ id: 'h1', name: 'web-01', inherited: false, environment: 'prod' }], loginTotal: 1 },
      },
      [`GET ${ws}/hosts/h1`]: {
        status: 200,
        body: {
          host: { id: 'h1', folderId: null, name: 'web-01', notes: '', tags: { own: [], inherited: { value: [], source: 'default' } } },
          endpoints: [{ id: 'e1', hostId: 'h1', kind: 'ssh', address: '10.0.0.5', port: 22, driver: '' }],
        },
      },
      [`GET ${ws}/hosts/h1/settings`]: { status: 200, body: { settings: {}, resolved: Object.fromEntries(settingKeys.map((k) => [k, k.endsWith('_profile') ? { ...unset, name: null } : unset])) } },
      [`POST ${ws}/hosts/h1/endpoints/e1/login-test`]: { status: 200, body: { result: 'accepted', message: 'It works.' } },
    });
    const api = new Api(() => {});
    await api.session();
    const profile = { id: 'p1', name: 'root', kind: 'ssh', secretType: 'password', username: 'root', comment: '', revision: 1 } as unknown as Profile;
    render(ProfileDialog, { context: apiContext(api), props: { workspace: 'w1', profile, onDone: vi.fn(), onClose: vi.fn() } });
    await screen.findByRole('option', { name: 'web-01 (prod)' });
    const secret = screen.getByLabelText('New password');
    const test = screen.getByRole('button', { name: 'Test login' });
    await fireEvent.input(secret, { target: { value: 'half' } });
    test.click();
    await fireEvent.input(secret, { target: { value: 'half-typed' } });
    await new Promise((done) => setTimeout(done, 50));
    expect(server.writes()).toHaveLength(0);
    test.click();
    await screen.findByText('It works.');
    expect(server.writes()).toHaveLength(1);
    expect(server.writes()[0].init.body).toContain('half-typed');
  });
});
