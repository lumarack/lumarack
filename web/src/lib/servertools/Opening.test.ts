import { fireEvent, render, screen, within } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import Workspace from '../workspace/Workspace.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn() }));

const ws = '/api/workspaces/w1';
const ok = (body: unknown): Reply => ({ status: 200, body });
const unset = { value: null, source: 'default' };
const hostRow = { id: 'h1', folderId: 'f1', name: 'db-01', environment: { value: 'prod', source: 'folder' }, tags: { own: [], inherited: { value: [], source: 'default' } } };
const resolved = {
  environment: { value: 'prod', source: 'host' },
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
};

describe('server tools in the workspace', () => {
  it('open once per host, from the detail panel', async () => {
    history.replaceState(null, '', '/?w=w1&host=h1');
    const server = fakeServer({
      'GET /api/session': ok(operator),
      'GET /api/workspaces': ok({ workspaces: [{ id: 'w1', name: 'A', color: '', role: 'operator' }] }),
      [`GET ${ws}/folders`]: ok({ folders: [{ id: 'f1', parentId: null, name: 'F', sortOrder: 0 }] }),
      [`GET ${ws}/smart-folders`]: ok({ smartFolders: [] }),
      [`GET ${ws}/hosts?folder=f1&limit=500`]: ok({ hosts: [hostRow], next: null }),
      [`GET ${ws}/hosts?unfiled=true&limit=500`]: ok({ hosts: [], next: null }),
      [`GET ${ws}/hosts/h1`]: ok({ host: { ...hostRow, notes: '' }, endpoints: [{ id: 'e1', hostId: 'h1', kind: 'ssh', address: '10.0.0.5', port: 22, driver: '' }] }),
      [`GET ${ws}/hosts/h1/settings`]: ok({ settings: {}, resolved }),
      [`POST ${ws}/hosts/h1/endpoints/e1/tools`]: { status: 409, body: { error: 'The host key is not confirmed.', code: 'host_key_unconfirmed' } },
    });
    const api = new Api(() => {});
    await api.session();
    render(Workspace, { context: apiContext(api) });
    const aside = () => screen.getByRole('complementary', { name: 'Detail' });
    const button = await within(aside()).findByRole('button', { name: 'Server tools on 10.0.0.5:22' });
    await fireEvent.click(button);
    const region = await screen.findByRole('region', { name: 'Server tools of db-01' });
    await within(region).findByRole('button', { name: 'Show host key' });
    await fireEvent.click(button);
    expect(screen.getAllByRole('region', { name: 'Server tools of db-01' })).toHaveLength(1);
    expect(server.calls.filter((c) => c.path.endsWith('/tools'))).toHaveLength(1);
  });
});
