import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import Workspace from './Workspace.svelte';

const nav = vi.hoisted(() => ({ replaceState: vi.fn(), pushState: vi.fn() }));
vi.mock('$app/navigation', () => nav);

const ws = '/api/workspaces/w1';
const folders: Reply = {
  status: 200,
  body: {
    folders: [
      { id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 },
      { id: 'f3', parentId: 'f1', name: 'DC1', sortOrder: 0 },
    ],
  },
};
const listHost = { id: 'h1', folderId: 'f3', name: 'db-01', environment: { value: 'prod', source: 'folder' } };
const unset = { value: null, source: 'default' };
const resolved = {
  environment: { value: 'prod', source: 'folder', folderId: 'f1', path: ['Frankfurt'] },
  ssh_credential_profile: { ...unset, name: null },
  bmc_credential_profile: {
    value: 'p2',
    source: 'folder',
    folderId: 'f3',
    path: ['Frankfurt', 'DC1'],
    name: 'DC1 iDRAC root',
  },
  jump_host: unset,
  ssh_user: { value: 'root', source: 'host' },
  ssh_port: unset,
  default_tags: { value: ['site:fra'], source: 'folder', folderId: 'f1', path: ['Frankfurt'] },
};
const hostSettings = (over: Record<string, unknown> = {}, own: Record<string, unknown> = { ssh_user: 'root' }): Reply => ({
  status: 200,
  body: { settings: own, resolved: { ...resolved, ...over } },
});
const hostDetail: Reply = {
  status: 200,
  body: {
    host: {
      ...listHost,
      notes: 'Primary database',
      tags: { own: ['rack:a12'], inherited: resolved.default_tags },
    },
    endpoints: [
      { id: 'e1', hostId: 'h1', kind: 'ssh', address: '10.0.0.5', port: 22, driver: '', tlsFingerprint: '' },
      { id: 'e2', hostId: 'h1', kind: 'bmc', address: '10.0.1.5', port: 443, driver: 'idrac', tlsFingerprint: '' },
    ],
  },
};
const profiles: Reply = {
  status: 200,
  body: {
    profiles: [
      { id: 'p1', name: 'Linux root', kind: 'ssh', secretType: 'password', username: 'linux-svc', createdAt: null, rotatedAt: null },
      { id: 'p2', name: 'DC1 iDRAC root', kind: 'bmc', secretType: 'password', username: 'idrac-svc', createdAt: null, rotatedAt: null },
      { id: 'p3', name: 'DC2 iDRAC root', kind: 'bmc', secretType: 'password', username: 'idrac-svc', createdAt: null, rotatedAt: null },
    ],
  },
};

function routes(role: string, extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', color: '', role }] } },
    [`GET ${ws}/folders`]: folders,
    [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
    [`GET ${ws}/hosts?folder=f1&limit=500`]: { status: 200, body: { hosts: [], next: null } },
    [`GET ${ws}/hosts?folder=f3&limit=500`]: { status: 200, body: { hosts: [listHost], next: null } },
    [`GET ${ws}/hosts?unfiled=true&limit=500`]: { status: 200, body: { hosts: [], next: null } },
    [`GET ${ws}/hosts/h1`]: hostDetail,
    [`GET ${ws}/hosts/h1/settings`]: hostSettings(),
    [`GET ${ws}/folders/f3/settings`]: {
      status: 200,
      body: { settings: { bmc_credential_profile: 'p2' }, resolved: { ...resolved, ssh_user: unset } },
    },
    [`GET ${ws}/credential-profiles`]: profiles,
    ...extra,
  });
}

const detail = () => screen.getByRole('complementary', { name: 'Detail' });

/** Opens the workspace with db-01 selected through the URL. */
async function openHost(role: string, extra: Record<string, Reply | Reply[]> = {}) {
  history.replaceState(null, '', '/?w=w1&host=h1');
  const server = routes(role, extra);
  render(Workspace, { context: apiContext(new Api(() => {})) });
  await within(detail()).findByText('10.0.0.5:22');
  return server;
}

function setting(label: string) {
  const term = within(detail()).getByText(label, { selector: 'dt' });
  return term.parentElement!;
}

beforeEach(() => {
  nav.replaceState.mockClear();
  nav.pushState.mockClear();
});

afterEach(() => vi.unstubAllGlobals());

describe('host detail', () => {
  it('restores the selection from the URL and shows endpoints, settings with sources and tags', async () => {
    await openHost('viewer');
    expect(screen.getByRole('treeitem', { name: /db-01/ })).toHaveAttribute('aria-selected', 'true');
    const d = detail();
    expect(within(d).getByRole('heading', { name: 'db-01' })).toBeInTheDocument();
    expect(within(d).getAllByText('prod')[0]).toHaveClass('lr-env--prod');
    expect(within(d).getByText('in Frankfurt / DC1')).toBeInTheDocument();
    expect(within(d).getByText('Primary database')).toBeInTheDocument();
    expect(within(d).getByText('10.0.1.5:443')).toHaveClass('mono-small');
    expect(within(d).getByText(/Not pinned yet/)).toBeInTheDocument();

    const bmc = setting('BMC credential profile');
    expect(within(bmc).getByText('DC1 iDRAC root')).toBeInTheDocument();
    expect(within(bmc).getByText('From Frankfurt / DC1')).toBeInTheDocument();
    expect(within(setting('SSH user')).getByText('Set on this host')).toBeInTheDocument();
    expect(within(setting('SSH port')).getAllByText('Not set')).toHaveLength(2);

    expect(within(d).getByRole('list', { name: 'Tags on this host' })).toHaveTextContent('rack:a12');
    expect(within(d).getByText('Default tags, from Frankfurt:')).toBeInTheDocument();
    expect(within(d).getByRole('list', { name: 'Default tags' })).toHaveTextContent('site:fra');
    // A viewer reads only.
    expect(within(d).queryByRole('button')).not.toBeInTheDocument();
    // The URL already names the selection; it is kept, not rewritten.
    expect(nav.replaceState).not.toHaveBeenCalled();
  });

  it('shows a missing profile as unknown', async () => {
    await openHost('viewer', {
      [`GET ${ws}/hosts/h1/settings`]: hostSettings({
        bmc_credential_profile: { value: 'gone', source: 'host', name: null },
      }),
    });
    expect(within(setting('BMC credential profile')).getByText('Unknown profile')).toBeInTheDocument();
  });

  it('lets an operator set an SSH user override, with profile selects disabled and explained', async () => {
    const server = await openHost('operator', {
      [`PUT ${ws}/hosts/h1/settings`]: hostSettings({ ssh_user: { value: 'deploy', source: 'host' } }, { ssh_user: 'deploy' }),
    });
    await fireEvent.click(within(detail()).getAllByRole('button', { name: 'Edit' })[0]);
    const dialog = await screen.findByRole('dialog', { name: 'Settings of host db-01' });
    const bmc = within(dialog).getByLabelText('BMC credential profile value');
    expect(bmc).toBeDisabled();
    expect(bmc).toHaveAccessibleDescription('Only workspace admins can change credential profiles.');
    await waitFor(() => expect(within(dialog).getByRole('option', { name: 'DC1 iDRAC root' })).toBeInTheDocument());

    // Profiles appear by name only: never their usernames or secret types.
    for (const el of [dialog, detail()]) expect(el.textContent).not.toMatch(/-svc|password/);
    const user = within(dialog).getByLabelText('SSH user value');
    expect(user).toHaveValue('root');
    await fireEvent.input(user, { target: { value: 'deploy' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save settings' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(server.bodyOf('PUT', `${ws}/hosts/h1/settings`)).toEqual({ ssh_user: 'deploy' });
    expect(within(setting('SSH user')).getByText('deploy')).toBeInTheDocument();
  });

  it('keeps a non-admin from changing a profile the host sets, and clears a key', async () => {
    const server = await openHost('operator', {
      [`GET ${ws}/hosts/h1/settings`]: hostSettings({}, { ssh_user: 'root', bmc_credential_profile: 'p2' }),
      [`PUT ${ws}/hosts/h1/settings`]: hostSettings(),
    });
    await fireEvent.click(within(detail()).getAllByRole('button', { name: 'Edit' })[0]);
    const dialog = await screen.findByRole('dialog');
    const checks = within(dialog).getAllByRole('checkbox', { name: 'Set on this host' });
    // BMC profile is the third key; its checkbox is disabled.
    expect(checks[2]).toBeDisabled();
    // Clearing SSH user (fifth key) inherits it again.
    await fireEvent.click(checks[4]);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save settings' }));
    await waitFor(() => expect(server.writes()).toHaveLength(1));
    expect(server.bodyOf('PUT', `${ws}/hosts/h1/settings`)).toEqual({ bmc_credential_profile: 'p2' });
  });

  it('shows the server refusing a profile change (T45) in the dialog', async () => {
    const msg = 'Only workspace admins can change which credential profile a host uses.';
    const server = await openHost('admin', {
      [`PUT ${ws}/hosts/h1/settings`]: { status: 403, body: { error: msg } },
    });
    await fireEvent.click(within(detail()).getAllByRole('button', { name: 'Edit' })[0]);
    const dialog = await screen.findByRole('dialog');
    const bmc = within(dialog).getByLabelText('BMC credential profile value');
    expect(bmc).toBeDisabled(); // inherited until set here
    await fireEvent.click(within(dialog).getAllByRole('checkbox')[2]);
    expect(bmc).toBeEnabled();
    await waitFor(() => expect(within(dialog).getByRole('option', { name: 'DC2 iDRAC root' })).toBeInTheDocument());
    await fireEvent.change(bmc, { target: { value: 'p3' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save settings' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(msg);
    expect(server.bodyOf('PUT', `${ws}/hosts/h1/settings`)).toEqual({ ssh_user: 'root', bmc_credential_profile: 'p3' });
  });

  it('refuses a port that is not a number before sending', async () => {
    const server = await openHost('operator');
    await fireEvent.click(within(detail()).getAllByRole('button', { name: 'Edit' })[0]);
    const dialog = await screen.findByRole('dialog');
    await fireEvent.click(within(dialog).getAllByRole('checkbox')[5]);
    await fireEvent.input(within(dialog).getByLabelText('SSH port value'), { target: { value: '22a' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save settings' }));
    expect(within(dialog).getByRole('alert')).toHaveTextContent('whole number');
    expect(server.writes()).toHaveLength(0);
  });

  it('adds an endpoint, showing the server error first', async () => {
    const bad = 'The address must be an IP address or DNS name, not loopback, link-local or multicast.';
    const created = { id: 'e3', hostId: 'h1', kind: 'bmc', address: 'bmc.example', port: 443, driver: 'ilo', tlsFingerprint: '' };
    const server = await openHost('operator', {
      [`POST ${ws}/hosts/h1/endpoints`]: [{ status: 400, body: { error: bad } }, { status: 201, body: created }],
    });
    await fireEvent.click(within(detail()).getByRole('button', { name: 'Add endpoint' }));
    const dialog = await screen.findByRole('dialog', { name: 'Add an endpoint to db-01' });
    await fireEvent.change(within(dialog).getByLabelText('Kind'), { target: { value: 'bmc' } });
    await fireEvent.input(within(dialog).getByLabelText('Address'), { target: { value: '127.0.0.1' } });
    await fireEvent.change(within(dialog).getByLabelText('Driver'), { target: { value: 'ilo' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Add endpoint' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(bad);
    await fireEvent.input(within(dialog).getByLabelText('Address'), { target: { value: 'bmc.example' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Add endpoint' }));
    expect(await within(detail()).findByText('bmc.example:443')).toBeInTheDocument();
    expect(server.bodyOf('POST', `${ws}/hosts/h1/endpoints`)).toEqual({
      kind: 'bmc',
      address: 'bmc.example',
      port: 443,
      driver: 'ilo',
    });
  });

  it('deletes an endpoint after confirming', async () => {
    const server = await openHost('operator', { [`DELETE ${ws}/hosts/h1/endpoints/e1`]: { status: 204 } });
    await fireEvent.click(within(detail()).getByRole('button', { name: 'Delete ssh endpoint 10.0.0.5:22' }));
    const dialog = await screen.findByRole('dialog');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete endpoint' }));
    await waitFor(() => expect(within(detail()).queryByText('10.0.0.5:22')).not.toBeInTheDocument());
    expect(server.writes()).toHaveLength(1);
  });

  it('saves tags and notes as typed, one tag per line', async () => {
    const server = await openHost('operator', {
      [`PUT ${ws}/hosts/h1/tags`]: { status: 200, body: { tags: ['rack:a12', 'role:db'] } },
      [`PATCH ${ws}/hosts/h1`]: { status: 200, body: { id: 'h1', folderId: 'f3', name: 'db-01', notes: '<b>x</b>' } },
    });
    await fireEvent.click(within(detail()).getAllByRole('button', { name: 'Edit' })[1]);
    let dialog = await screen.findByRole('dialog', { name: 'Tags of db-01' });
    await fireEvent.input(within(dialog).getByLabelText('Tags'), { target: { value: 'rack:a12\n\n role:db \n' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save tags' }));
    await waitFor(() => expect(within(detail()).getByRole('list', { name: 'Tags on this host' })).toHaveTextContent('role:db'));
    expect(server.bodyOf('PUT', `${ws}/hosts/h1/tags`)).toEqual({ tags: ['rack:a12', 'role:db'] });

    await fireEvent.click(within(detail()).getByRole('button', { name: 'Edit notes' }));
    dialog = await screen.findByRole('dialog', { name: 'Notes of db-01' });
    await fireEvent.input(within(dialog).getByLabelText('Notes'), { target: { value: '<b>x</b>' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save notes' }));
    // Notes are text, never HTML.
    expect(await within(detail()).findByText('<b>x</b>')).toBeInTheDocument();
    expect(detail().querySelector('b')).toBeNull();
    expect(server.bodyOf('PATCH', `${ws}/hosts/h1`)).toEqual({ notes: '<b>x</b>' });
  });
});

describe('selection in the URL', () => {
  it('follows back and forward', async () => {
    await openHost('viewer');
    history.replaceState(null, '', '/?w=w1&folder=f3');
    window.dispatchEvent(new PopStateEvent('popstate'));
    await waitFor(() => expect(screen.getByRole('treeitem', { name: 'DC1' })).toHaveAttribute('aria-selected', 'true'));
    expect(within(detail()).getByRole('heading', { name: 'DC1' })).toBeInTheDocument();
    history.replaceState(null, '', '/?w=w1');
    window.dispatchEvent(new PopStateEvent('popstate'));
    await waitFor(() => expect(within(detail()).getByText('Nothing selected.')).toBeInTheDocument());
  });

  it('ignores a host ID that is not valid or not in the workspace', async () => {
    for (const [id, reply] of [
      ['..', null],
      ['h9', { status: 404, body: { error: 'No such host, endpoint or folder.' } }],
    ] as const) {
      history.replaceState(null, '', `/?w=w1&host=${id}`);
      const server = routes('viewer', reply ? { [`GET ${ws}/hosts/h9`]: reply } : {});
      const view = render(Workspace, { context: apiContext(new Api(() => {})) });
      await waitFor(() => expect(within(detail()).getByText('Nothing selected.')).toBeInTheDocument());
      await waitFor(() => expect(nav.replaceState).toHaveBeenCalledWith(expect.objectContaining({ search: '?w=w1' }), {}));
      expect(server.calls.filter((c) => c.path.includes('/hosts/') && !c.path.includes('h9'))).toHaveLength(0);
      view.unmount();
      nav.replaceState.mockClear();
      vi.unstubAllGlobals();
    }
  });

  it('drops a restore that a newer one overtook', async () => {
    let answer: (r: Response) => void = () => {};
    await openHost('viewer');
    const slow = vi.fn((path: string, init?: RequestInit) =>
      path === `${ws}/hosts/h1` ? new Promise<Response>((r) => (answer = r)) : realFetch(path, init),
    );
    const realFetch = globalThis.fetch;
    vi.stubGlobal('fetch', slow);
    history.replaceState(null, '', '/?w=w1&host=h1');
    window.dispatchEvent(new PopStateEvent('popstate'));
    history.replaceState(null, '', '/?w=w1&folder=f3');
    window.dispatchEvent(new PopStateEvent('popstate'));
    await waitFor(() => expect(screen.getByRole('treeitem', { name: 'DC1' })).toHaveAttribute('aria-selected', 'true'));
    answer(new Response(JSON.stringify(hostDetail.body), { headers: { 'Content-Type': 'application/json' } }));
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.getByRole('treeitem', { name: 'DC1' })).toHaveAttribute('aria-selected', 'true');
  });
});

describe('folder detail', () => {
  it('shows the folder environment, settings set on it and its host count, and records it in the URL', async () => {
    history.replaceState(null, '', '/?w=w1');
    routes('operator');
    render(Workspace, { context: apiContext(new Api(() => {})) });
    const frankfurt = await screen.findByRole('treeitem', { name: 'Frankfurt' });
    await fireEvent.click(frankfurt);
    await fireEvent.click(await screen.findByRole('treeitem', { name: 'DC1' }));
    await fireEvent.click(screen.getByRole('treeitem', { name: 'DC1' }));
    expect(nav.pushState).toHaveBeenLastCalledWith(expect.objectContaining({ search: '?w=w1&folder=f3' }), {});
    const d = detail();
    await within(d).findByText('Environment', { selector: 'dt' });
    expect(await within(setting('Environment')).findByText('From Frankfurt')).toBeInTheDocument();
    expect(within(d).getAllByText('prod')[0]).toHaveClass('lr-env--prod');
    expect(within(setting('BMC credential profile')).getByText('Set on this folder')).toBeInTheDocument();
    expect(within(d).getByText('1 host directly in this folder')).toBeInTheDocument();
  });
});
