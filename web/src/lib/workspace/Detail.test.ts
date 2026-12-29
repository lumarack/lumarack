import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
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
  terminal_font_size: unset,
  host_stats: unset,
  shell_prompt: unset,
  bmc_actions: unset,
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
      { id: 'e1', hostId: 'h1', kind: 'ssh', address: '10.0.0.5', port: 22, driver: '' },
      { id: 'e2', hostId: 'h1', kind: 'bmc', address: '10.0.1.5', port: 443, driver: 'idrac', experimentalLogin: true },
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

const keyPath = `${ws}/hosts/h1/endpoints/e1/host-key`;
const fpA = 'SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const fpB = 'SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB';
const keyInfo = (fingerprint: string, byName?: string) => ({
  type: 'ssh-ed25519',
  fingerprint,
  at: new Date().toISOString(),
  by: 'u2',
  ...(byName ? { byName } : {}),
});
const hostKey = (over: Record<string, unknown> = {}): Reply => ({
  status: 200,
  body: {
    hostId: 'h1',
    hostName: 'db-01',
    endpointId: 'e1',
    address: '10.0.0.5',
    port: 22,
    state: 'none',
    pinned: null,
    pending: null,
    sshProfile: null,
    sshUser: '',
    jumpChain: [],
    jumpChainRefused: false,
    chainChanged: false,
    ...over,
  },
});

/** Read twice when a host opens: by the certificate's section, and for Copy password. */
const pinPath = `${ws}/hosts/h1/endpoints/e2/tls-pin`;
const consolePath = `${ws}/hosts/h1/endpoints/e2/console`;
const freeConsole = { inUse: false, byYou: false, holder: null, since: null };
const certInfo = (fingerprint: string, over: Record<string, unknown> = {}) => ({
  fingerprint,
  certSha256: 'AB:CD:EF',
  subject: 'CN=idrac-db01',
  issuer: 'CN=idrac-db01',
  serial: '7',
  notBefore: '2026-01-01T00:00:00Z',
  notAfter: '2036-01-01T00:00:00Z',
  keyType: 'ECDSA P-256',
  profile: 'modern',
  version: 'TLS 1.3',
  suite: 'TLS_AES_128_GCM_SHA256',
  at: new Date().toISOString(),
  by: 'u2',
  revision: `rev-${fingerprint}`,
  ...over,
});
const tlsPin = (over: Record<string, unknown> = {}) => ({
  status: 200,
  body: {
    hostId: 'h1',
    hostName: 'db-01',
    endpointId: 'e2',
    kind: 'bmc',
    driver: 'idrac',
    address: '10.0.1.5',
    port: 443,
    state: 'none',
    pinned: null,
    pending: null,
    bmcProfile: null,
    ...over,
  },
});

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
    [`GET ${ws}/hosts/h1/endpoints/e1/host-key`]: hostKey(),
    [`GET ${pinPath}`]: tlsPin(),
    [`GET ${consolePath}`]: { status: 200, body: freeConsole },
    [`GET ${ws}/credential-profiles`]: profiles,
    ...extra,
  });
}

const detail = () => screen.getByRole('complementary', { name: 'Detail' });

/** Opens the workspace with db-01 selected through the URL. */
async function openHost(role: string, extra: Record<string, Reply | Reply[]> = {}, desktop = false) {
  history.replaceState(null, '', '/?w=w1&host=h1');
  const server = routes(role, extra);
  const context = new Map<symbol, unknown>([...apiContext(new Api(() => {}))]);
  if (desktop) for (const [k, v] of shellContext({ logout: () => {}, instanceAdmin: () => true, desktop: () => true })) context.set(k, v);
  render(Workspace, { context });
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
    expect(await within(d).findByText('Not pinned')).toBeInTheDocument();

    const bmc = setting('BMC credential profile');
    expect(within(bmc).getByText('DC1 iDRAC root')).toBeInTheDocument();
    expect(within(bmc).getByText('From Frankfurt / DC1')).toBeInTheDocument();
    expect(within(setting('SSH user')).getByText('Set on this host')).toBeInTheDocument();
    expect(within(setting('SSH port')).getAllByText('Not set')).toHaveLength(2);

    expect(within(d).getByRole('list', { name: 'Tags on this host' })).toHaveTextContent('rack:a12');
    expect(within(d).getByText('Default tags, from Frankfurt:')).toBeInTheDocument();
    expect(within(d).getByRole('list', { name: 'Default tags' })).toHaveTextContent('site:fra');
    // A viewer reads only; the favourites toggle is their own.
    expect(within(d).getByRole('button')).toHaveTextContent('Add to favourites');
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
    const created = { id: 'e3', hostId: 'h1', kind: 'bmc', address: 'bmc.example', port: 443, driver: 'ilo' };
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

describe('SSH host key', () => {
  const pending = hostKey({
    state: 'pending',
    pending: keyInfo(fpA, 'oper'),
    sshProfile: { id: 'p1', name: 'Linux root', username: 'linux-svc' },
    sshUser: 'root',
    jumpChain: [
      { id: 'h7', name: 'jump-fra' },
      { id: 'h8', name: 'jump-edge' },
    ],
  });

  it('shows an operator the state and Fetch key, but no Confirm or Reset', async () => {
    const server = await openHost('operator', {
      [`GET ${keyPath}`]: [hostKey(), hostKey({ state: 'pending', pending: keyInfo(fpA) })],
      [`POST ${keyPath}/scan`]: { status: 200, body: { fingerprint: fpA, keyType: 'ssh-ed25519', state: 'pending' } },
    });
    const d = detail();
    expect(await within(d).findByText('Not fetched yet')).toBeInTheDocument();
    await fireEvent.click(within(d).getByRole('button', { name: 'Fetch key' }));
    expect(await within(d).findByText('Waiting for an admin')).toBeInTheDocument();
    expect(within(d).getByText(fpA)).toHaveClass('mono-small');
    expect(within(d).getByText('The key now waits for an admin to confirm it.')).toBeInTheDocument();
    expect(within(d).queryByRole('button', { name: 'Confirm' })).not.toBeInTheDocument();
    expect(within(d).queryByRole('button', { name: 'Reset pin' })).not.toBeInTheDocument();
    expect(server.writes().map((c) => c.path)).toEqual([`${keyPath}/scan`]);
  });

  it('shows a viewer the state without any button', async () => {
    await openHost('viewer', { [`GET ${keyPath}`]: pending });
    expect(await within(detail()).findByText('Waiting for an admin')).toBeInTheDocument();
    expect(within(detail()).getByRole('button')).toHaveTextContent('Add to favourites');
  });

  it('lets an admin confirm the shown key after seeing what goes to the device', async () => {
    const server = await openHost('admin', {
      [`GET ${keyPath}`]: [pending, pending, hostKey({ state: 'pinned', pinned: keyInfo(fpA, 'root-admin') })],
      [`POST ${keyPath}/confirm`]: { status: 204 },
    });
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Confirm' }));
    const dialog = await screen.findByRole('dialog', { name: 'Confirm the SSH host key of db-01?' });
    for (const text of [fpA, 'ssh-ed25519', '10.0.0.5:22', 'Linux root', 'linux-svc', 'root']) {
      expect(within(dialog).getByText(text)).toBeInTheDocument();
    }
    expect(within(dialog).getByText(/by oper/)).toBeInTheDocument();
    expect(within(dialog).getByText('prod')).toHaveClass('lr-env--prod');
    expect(within(dialog).getByRole('list', { name: 'Jump hosts, nearest first' })).toHaveTextContent(/jump-fra\s*jump-edge/);
    expect(within(dialog).queryByText(/replaces a different pinned key/)).not.toBeInTheDocument();
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Confirm key' })).toBeEnabled());
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm key' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(server.bodyOf('POST', `${keyPath}/confirm`)).toEqual({ fingerprint: fpA });
    expect(await within(detail()).findByText('Pinned')).toBeInTheDocument();
  });

  it('warns about a changed key and shows a key that changed meanwhile instead of pinning it', async () => {
    const stale = 'The key waiting for confirmation changed since it was shown. Check the new key.';
    const changed = (fp: string) => hostKey({ state: 'changed', pinned: keyInfo(fpB, 'root-admin'), pending: keyInfo(fp, 'oper') });
    const fpC = 'SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC';
    const server = await openHost('admin', {
      [`GET ${keyPath}`]: [changed(fpA), changed(fpA), changed(fpC)],
      [`POST ${keyPath}/confirm`]: { status: 409, body: { error: stale } },
    });
    expect(await within(detail()).findByText('Key changed')).toBeInTheDocument();
    // Both keys are shown, labelled, so the offered one is never taken for the pin.
    expect(within(detail()).getByText(/Pinned:/)).toHaveTextContent(fpB);
    expect(within(detail()).getByText(/Offered:/)).toHaveTextContent(fpA);
    await fireEvent.click(within(detail()).getByRole('button', { name: 'Confirm' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/replaces a different pinned key/)).toHaveTextContent(fpB);
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Confirm key' })).toBeEnabled());
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm key' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(stale);
    expect(await within(dialog).findByText(fpC)).toBeInTheDocument();
    expect(server.bodyOf('POST', `${keyPath}/confirm`)).toEqual({ fingerprint: fpA });
  });

  it('shows the address the server read, and refuses a key fetched through another chain', async () => {
    // The panel still shows 10.0.0.5; the endpoint now points elsewhere.
    const moved = hostKey({ ...(pending.body as object), address: '203.0.113.9', chainChanged: true });
    await openHost('admin', { [`GET ${keyPath}`]: [pending, moved] });
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Confirm' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText('203.0.113.9:22')).toBeInTheDocument();
    expect(within(dialog).queryByText('10.0.0.5:22')).not.toBeInTheDocument();
    expect(within(dialog).getByText(/other jump hosts/)).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Confirm key' })).toBeDisabled();
  });

  it('lets an admin reset the pin', async () => {
    const server = await openHost('admin', {
      [`GET ${keyPath}`]: [hostKey({ state: 'pinned', pinned: keyInfo(fpA) }), hostKey({ state: 'pinned', pinned: keyInfo(fpA) }), hostKey()],
      [`DELETE ${keyPath}`]: { status: 204 },
    });
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Reset pin' }));
    const dialog = await screen.findByRole('dialog', { name: 'Reset the SSH host key pin of db-01?' });
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Reset pin' })).toBeEnabled());
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset pin' }));
    expect(await within(detail()).findByText('Not fetched yet')).toBeInTheDocument();
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([`DELETE ${keyPath}`]);
  });
});

describe('TLS certificate', () => {
  const pending = tlsPin({
    state: 'pending',
    pending: certInfo(fpA, { byName: 'oper' }),
    bmcProfile: { id: 'p2', name: 'DC1 iDRAC root', username: 'idrac-svc' },
  });

  it('shows an operator the state and Fetch certificate, but no Confirm or Reset', async () => {
    const server = await openHost('operator', {
      [`GET ${pinPath}`]: [tlsPin(), tlsPin({ state: 'pending', pending: certInfo(fpA) })],
      [`POST ${pinPath}/scan`]: { status: 200, body: { fingerprint: fpA, profile: 'modern', version: 'TLS 1.3', suite: 'x', state: 'pending' } },
    });
    const d = detail();
    expect(await within(d).findByText('Not pinned')).toBeInTheDocument();
    await fireEvent.click(within(d).getByRole('button', { name: 'Fetch certificate' }));
    expect(await within(d).findByText('The certificate now waits for an admin to confirm it.')).toBeInTheDocument();
    expect(await within(d).findByText('Waiting for an admin')).toBeInTheDocument();
    expect(within(d).getByText(fpA)).toHaveClass('mono-small');
    expect(within(d).queryByRole('button', { name: 'Confirm TLS certificate' })).not.toBeInTheDocument();
    expect(within(d).queryByRole('button', { name: 'Reset pin of the TLS certificate' })).not.toBeInTheDocument();
    expect(server.writes().map((c) => c.path)).toEqual([`${pinPath}/scan`]);
  });

  it('shows a viewer the state without any button', async () => {
    await openHost('viewer', { [`GET ${pinPath}`]: pending });
    expect(await within(detail()).findByText('Waiting for an admin')).toBeInTheDocument();
    expect(within(detail()).getByRole('button')).toHaveTextContent('Add to favourites');
  });

  it('shows a fetch refusal from the server', async () => {
    const msg = 'The TLS handshake failed.';
    await openHost('operator', { [`POST ${pinPath}/scan`]: { status: 502, body: { error: msg } } });
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Fetch certificate' }));
    expect(await within(detail()).findByRole('alert')).toHaveTextContent(msg);
  });

  it('lets an admin confirm the shown certificate after seeing the BMC profile and the TLS version', async () => {
    const server = await openHost('admin', {
      [`GET ${pinPath}`]: [pending, pending, pending, tlsPin({ state: 'pinned', pinned: certInfo(fpA, { byName: 'root-admin' }) })],
      [`POST ${pinPath}/confirm`]: { status: 204 },
    });
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Confirm TLS certificate' }));
    const dialog = await screen.findByRole('dialog', { name: 'Confirm the TLS certificate of db-01?' });
    for (const text of [fpA, 'AB:CD:EF', 'ECDSA P-256', '10.0.1.5:443', 'TLS 1.3', 'TLS_AES_128_GCM_SHA256', 'DC1 iDRAC root', 'idrac-svc']) {
      expect(within(dialog).getByText(text)).toBeInTheDocument();
    }
    expect(within(dialog).getAllByText('CN=idrac-db01')).toHaveLength(2);
    expect(within(dialog).getByText(/by oper/)).toBeInTheDocument();
    expect(within(dialog).getByText('prod')).toHaveClass('lr-env--prod');
    expect(within(dialog).queryByText(/legacy TLS/)).not.toBeInTheDocument();
    expect(within(dialog).queryByText(/replaces a different pinned key/)).not.toBeInTheDocument();
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Confirm certificate' })).toBeEnabled());
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm certificate' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(server.bodyOf('POST', `${pinPath}/confirm`)).toEqual({ fingerprint: fpA, revision: `rev-${fpA}` });
    expect(await within(detail()).findByText('The certificate is pinned.')).toBeInTheDocument();
  });

  it('marks legacy TLS, warns about a changed key, and shows a certificate that changed meanwhile instead of pinning it', async () => {
    const stale = 'The certificate waiting for confirmation changed since it was shown. Check the new certificate.';
    const legacy = { profile: 'legacy', version: 'TLS 1.0', suite: 'TLS_RSA_WITH_AES_128_CBC_SHA', byName: 'oper' };
    const changed = (fp: string) => tlsPin({ state: 'changed', pinned: certInfo(fpB), pending: certInfo(fp, legacy) });
    const fpC = 'SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC';
    const server = await openHost('admin', {
      [`GET ${pinPath}`]: [changed(fpA), changed(fpA), changed(fpA), changed(fpC)],
      [`POST ${pinPath}/confirm`]: { status: 409, body: { error: stale } },
    });
    const d = detail();
    expect(await within(d).findByText('Certificate changed')).toBeInTheDocument();
    expect(within(d).getByText('Legacy TLS')).toBeInTheDocument();
    expect(within(d).getByText(/Pinned:/)).toHaveTextContent(fpB);
    expect(within(d).getByText(/Offered:/)).toHaveTextContent(fpA);
    await fireEvent.click(within(d).getByRole('button', { name: 'Confirm TLS certificate' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/replaces a different pinned key/)).toHaveTextContent(fpB);
    expect(within(dialog).getByText(/connected only with legacy TLS \(TLS 1\.0\)/)).toHaveTextContent('iDRAC9');
    expect(within(dialog).getByText('TLS_RSA_WITH_AES_128_CBC_SHA')).toBeInTheDocument();
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Confirm certificate' })).toBeEnabled());
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm certificate' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(stale);
    expect(await within(dialog).findByText(fpC)).toBeInTheDocument();
    expect(server.bodyOf('POST', `${pinPath}/confirm`)).toEqual({ fingerprint: fpA, revision: `rev-${fpA}` });
  });

  it('closes the dialog when the certificate was confirmed or reset meanwhile', async () => {
    const stale = 'No certificate is waiting for confirmation.';
    await openHost('admin', {
      [`GET ${pinPath}`]: [pending, pending, pending, tlsPin({ state: 'pinned', pinned: certInfo(fpA) })],
      [`POST ${pinPath}/confirm`]: { status: 409, body: { error: stale } },
    });
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Confirm TLS certificate' }));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Confirm certificate' })).toBeEnabled());
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Confirm certificate' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(within(detail()).getByRole('alert')).toHaveTextContent(stale);
    expect(within(detail()).getByText('Pinned')).toBeInTheDocument();
  });

  it('keeps Confirm disabled until the server answered, and shows the address it read', async () => {
    const moved = tlsPin({ ...(pending.body as object), address: '203.0.113.9' });
    await openHost('admin', { [`GET ${pinPath}`]: pending });
    const fake = globalThis.fetch;
    let answer: (r: Response) => void = () => {};
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string, init?: RequestInit) =>
        path === pinPath ? new Promise<Response>((r) => (answer = r)) : fake(path, init),
      ),
    );
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Confirm TLS certificate' }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByRole('button', { name: 'Confirm certificate' })).toBeDisabled();
    answer(new Response(JSON.stringify(moved.body), { status: 200, headers: { 'Content-Type': 'application/json' } }));
    expect(await within(dialog).findByText('203.0.113.9:443')).toBeInTheDocument();
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Confirm certificate' })).toBeEnabled());
  });

  it('lets an admin reset the pin', async () => {
    const pinned = tlsPin({ state: 'pinned', pinned: certInfo(fpA) });
    const server = await openHost('admin', {
      [`GET ${pinPath}`]: [pinned, pinned, pinned, tlsPin()],
      [`DELETE ${pinPath}`]: { status: 204 },
    });
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Reset pin of the TLS certificate' }));
    const dialog = await screen.findByRole('dialog', { name: 'Reset the TLS certificate pin of db-01?' });
    await waitFor(() => expect(within(dialog).getByRole('button', { name: 'Reset pin' })).toBeEnabled());
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset pin' }));
    expect(await within(detail()).findByText('Not pinned')).toBeInTheDocument();
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([`DELETE ${pinPath}`]);
  });
});

describe('BMC panel', () => {
  const ticketPath = `${ws}/hosts/h1/endpoints/e2/bmc-ticket`;
  const url = 'https://e2.bmc.example.com/.lumarack/open?ticket=t1';
  const pinned = tlsPin({ state: 'pinned', pinned: certInfo(fpA) });
  const lab = { [`GET ${ws}/hosts/h1/settings`]: hostSettings({ environment: { value: 'lab', source: 'host' } }) };

  /** A new tab the panel opens into; null stands for a blocked one. */
  function stubOpen(blocked = false) {
    const tab = { opener: {} as unknown, location: { replace: vi.fn() }, close: vi.fn() };
    const open = vi.fn(() => (blocked ? null : tab));
    vi.stubGlobal('open', open);
    return { open, tab };
  }

  it('opens the panel of a pinned endpoint in a new tab without a link back to the app', async () => {
    const { open, tab } = stubOpen();
    const server = await openHost('operator', { ...lab, [`GET ${pinPath}`]: pinned, [`POST ${ticketPath}`]: { status: 200, body: { url } } });
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Open BMC panel of db-01' }));
    await waitFor(() => expect(tab.location.replace).toHaveBeenCalledWith(url));
    expect(open).toHaveBeenCalledWith('about:blank', '_blank');
    expect(tab.opener).toBeNull();
    expect(server.writes().map((c) => c.path)).toEqual([ticketPath, `${ws}/recent`]);
  });

  it('shows the link when the browser blocks the tab, and the server message on refusal', async () => {
    stubOpen(true);
    await openHost('operator', {
      ...lab,
      [`GET ${pinPath}`]: pinned,
      [`POST ${ticketPath}`]: [{ status: 200, body: { url } }, { status: 409, body: { error: 'The BMC certificate changed.' } }],
    });
    const button = await within(detail()).findByRole('button', { name: 'Open BMC panel of db-01' });
    await fireEvent.click(button);
    const link = await screen.findByRole('link', { name: 'Open the BMC panel of db-01' });
    expect(link).toHaveAttribute('href', url);
    expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    await fireEvent.click(button);
    expect(await screen.findByRole('alert')).toHaveTextContent('The BMC certificate changed.');
  });

  it('asks before opening a production panel', async () => {
    const { tab } = stubOpen();
    const server = await openHost('operator', { [`GET ${pinPath}`]: pinned, [`POST ${ticketPath}`]: { status: 200, body: { url } } });
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Open BMC panel of db-01' }));
    const dialog = await screen.findByRole('dialog', { name: 'Open the BMC panel of prod host db-01?' });
    expect(within(dialog).getByText('prod')).toHaveClass('lr-env--prod');
    expect(server.writes()).toEqual([]);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Open panel' }));
    await waitFor(() => expect(tab.location.replace).toHaveBeenCalledWith(url));
  });

  it('offers the panel only once pinned, never to viewers, and from the palette', async () => {
    const { tab } = stubOpen();
    await openHost('operator', { ...lab, [`POST ${ticketPath}`]: { status: 200, body: { url } } });
    expect(await within(detail()).findByText('Not pinned')).toBeInTheDocument();
    expect(within(detail()).queryByRole('button', { name: /Open BMC panel/ })).not.toBeInTheDocument();
    await fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    await fireEvent.click(await screen.findByRole('option', { name: /Open BMC panel of db-01/ }));
    await waitFor(() => expect(tab.location.replace).toHaveBeenCalledWith(url));
  });

  it('on desktop, asks the app to open the panel in the default browser and opens no tab (T8.D2)', async () => {
    const { open } = stubOpen();
    const server = await openHost('operator', { ...lab, [`GET ${pinPath}`]: pinned, [`POST ${ticketPath}`]: { status: 200, body: { opened: true } } }, true);
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Open BMC panel of db-01' }));
    await waitFor(() => expect(server.writes().map((c) => c.path)).toEqual([ticketPath]));
    expect(open).not.toHaveBeenCalled();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('on desktop, shows the server message when the panel cannot be opened', async () => {
    stubOpen();
    await openHost('operator', { ...lab, [`GET ${pinPath}`]: pinned, [`POST ${ticketPath}`]: { status: 502, body: { error: 'The panel could not be opened in your web browser.' } } }, true);
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Open BMC panel of db-01' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('could not be opened in your web browser');
  });

  it('shows a viewer no panel action', async () => {
    await openHost('viewer', { [`GET ${pinPath}`]: pinned });
    expect(await within(detail()).findByText('Pinned')).toBeInTheDocument();
    expect(within(detail()).queryByRole('button', { name: /Open BMC panel/ })).not.toBeInTheDocument();
  });
});

describe('port forwards (desktop, T8.D2)', () => {
  const fwPath = `${ws}/forwards`;
  const openPath = `${ws}/hosts/h1/endpoints/e1/forwards`;
  const fw = { id: 'f1', hostId: 'h1', endpointId: 'e1', localPort: 15432, remoteHost: 'db.internal', remotePort: 5432, started: '2026-12-06T10:00:00Z', connections: 1 };

  it('is offered on desktop only, for roles with connect', async () => {
    await openHost('operator');
    expect(within(detail()).queryByRole('group', { name: 'Port forwards' })).not.toBeInTheDocument();
  });

  it('starts a forward with the typed ports, lists it and stops it', async () => {
    const server = await openHost(
      'operator',
      {
        [`GET ${fwPath}`]: [{ status: 200, body: { forwards: [] } }, { status: 200, body: { forwards: [fw] } }, { status: 200, body: { forwards: [] } }],
        [`POST ${openPath}`]: { status: 201, body: fw },
        [`DELETE ${fwPath}/f1`]: { status: 204 },
      },
      true,
    );
    const group = await within(detail()).findByRole('group', { name: 'Port forwards' });
    await fireEvent.click(within(group).getByRole('button', { name: 'Add a port forward through db-01' }));
    await fireEvent.input(within(group).getByLabelText('Local port'), { target: { value: '15432' } });
    await fireEvent.input(within(group).getByLabelText('Destination host'), { target: { value: 'DB.internal ' } });
    await fireEvent.input(within(group).getByLabelText('Destination port'), { target: { value: '5432' } });
    await fireEvent.click(within(group).getByRole('button', { name: 'Start forwarding' }));
    expect(await within(group).findByText('127.0.0.1:15432 → db.internal:5432')).toBeInTheDocument();
    expect(server.bodyOf('POST', openPath)).toEqual({ localPort: 15432, remoteHost: 'db.internal', remotePort: 5432 });
    await fireEvent.click(within(group).getByRole('button', { name: 'Stop forwarding 127.0.0.1:15432' }));
    await waitFor(() => expect(within(group).queryByText('127.0.0.1:15432 → db.internal:5432')).not.toBeInTheDocument());
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([`POST ${openPath}`, `DELETE ${fwPath}/f1`]);
  });

  it('checks the ports before sending, and shows the server message', async () => {
    const server = await openHost(
      'operator',
      {
        [`GET ${fwPath}`]: { status: 200, body: { forwards: [] } },
        [`POST ${openPath}`]: { status: 409, body: { error: 'That local port is in use. Choose another one.' } },
      },
      true,
    );
    const group = await within(detail()).findByRole('group', { name: 'Port forwards' });
    await fireEvent.click(within(group).getByRole('button', { name: 'Add a port forward through db-01' }));
    await fireEvent.input(within(group).getByLabelText('Local port'), { target: { value: '80' } });
    await fireEvent.input(within(group).getByLabelText('Destination port'), { target: { value: '5432' } });
    await fireEvent.click(within(group).getByRole('button', { name: 'Start forwarding' }));
    expect(await within(group).findByRole('alert')).toHaveTextContent('from 1024 to 65535');
    expect(server.writes()).toEqual([]);
    await fireEvent.input(within(group).getByLabelText('Local port'), { target: { value: '' } });
    await fireEvent.click(within(group).getByRole('button', { name: 'Start forwarding' }));
    expect(await within(group).findByRole('alert')).toHaveTextContent('That local port is in use');
    expect(server.bodyOf('POST', openPath)).toEqual({ localPort: 0, remoteHost: 'localhost', remotePort: 5432 });
  });

  it('is not offered to a viewer', async () => {
    await openHost('viewer', { [`GET ${fwPath}`]: { status: 200, body: { forwards: [] } } }, true);
    await within(detail()).findByText('10.0.0.5:22');
    expect(within(detail()).queryByRole('group', { name: 'Port forwards' })).not.toBeInTheDocument();
  });
});

describe('console lock', () => {
  const held = (o: Record<string, unknown> = {}) => ({
    status: 200,
    body: { inUse: true, byYou: false, holder: 'alice', since: '2026-12-03T14:02:00Z', ...o },
  });
  const pinned = tlsPin({ state: 'pinned', pinned: certInfo(fpA) });

  it('shows an operator who holds the console, without Release', async () => {
    await openHost('operator', { [`GET ${pinPath}`]: pinned, [`GET ${consolePath}`]: held() });
    const status = await within(detail()).findByText(/Console in use by/);
    expect(status).toHaveTextContent(/Console in use by alice since/);
    expect(within(status).getByText('alice')).toBeInTheDocument();
    expect(within(detail()).queryByRole('button', { name: /Release the console/ })).not.toBeInTheDocument();
  });

  it('tells the holder the console is open in another tab', async () => {
    await openHost('operator', { [`GET ${pinPath}`]: pinned, [`GET ${consolePath}`]: held({ byYou: true }) });
    expect(await within(detail()).findByText('Console open in another tab')).toBeInTheDocument();
    expect(within(detail()).queryByText(/in use by/)).not.toBeInTheDocument();
  });

  it('shows nothing when free', async () => {
    const server = await openHost('operator', { [`GET ${pinPath}`]: pinned });
    await waitFor(() => expect(server.calls.some((c) => c.path === consolePath)).toBe(true));
    expect(within(detail()).queryByText(/Console/)).not.toBeInTheDocument();
  });

  it('never asks for viewers', async () => {
    const viewer = await openHost('viewer', { [`GET ${pinPath}`]: pinned });
    expect(await within(detail()).findByText('Pinned')).toBeInTheDocument();
    expect(viewer.calls.some((c) => c.path === consolePath)).toBe(false);
  });

  it('lets an admin release the console after confirming', async () => {
    const server = await openHost('admin', {
      [`GET ${pinPath}`]: pinned,
      [`GET ${consolePath}`]: [held(), { status: 200, body: freeConsole }],
      [`DELETE ${consolePath}`]: { status: 204 },
    });
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Release the console of db-01' }));
    const dialog = await screen.findByRole('dialog', { name: 'Release the console of db-01?' });
    expect(within(dialog).getByText('alice')).toBeInTheDocument();
    expect(server.writes()).toEqual([]);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Release console' }));
    expect(await within(detail()).findByText('The console is released.')).toBeInTheDocument();
    expect(within(detail()).queryByText(/in use by/)).not.toBeInTheDocument();
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([`DELETE ${consolePath}`]);
  });

  it('shows the server message when the release fails', async () => {
    await openHost('admin', {
      [`GET ${pinPath}`]: pinned,
      [`GET ${consolePath}`]: held(),
      [`DELETE ${consolePath}`]: { status: 403, body: { error: 'You do not have permission to do this.' } },
    });
    await fireEvent.click(await within(detail()).findByRole('button', { name: 'Release the console of db-01' }));
    const dialog = await screen.findByRole('dialog', { name: 'Release the console of db-01?' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Release console' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('You do not have permission to do this.');
  });
});

describe('Telnet targets (T9.7)', () => {
  const telnetPath = `${ws}/hosts/h1/telnet`;
  const t1 = { id: 't1', hostId: 'h1', address: '10.0.0.9', port: 23, createdAt: '2026-12-01T00:00:00Z' };
  const policy = (mode: string): Reply => ({ status: 200, body: { mode } });

  it('keeps existing targets listed while the policy is off, with no Open, and hides admin controls from operators', async () => {
    await openHost('operator', { [`GET ${ws}/telnet-policy`]: policy('off'), [`GET ${telnetPath}`]: { status: 200, body: [t1] } });
    const d = detail();
    expect(await within(d).findByText('10.0.0.9:23')).toBeInTheDocument();
    expect(within(d).getByText('Telnet is off')).toBeInTheDocument();
    expect(within(d).getByText(/Telnet is off in this workspace/)).toHaveTextContent('Workspace admins turn it on in Workspace settings.');
    expect(within(d).getByRole('link', { name: 'Workspace settings' })).toHaveAttribute('href', '/workspace-settings?w=w1#telnet');
    expect(within(d).queryByRole('button', { name: /Open Telnet/ })).toBeNull();
    expect(within(d).queryByRole('button', { name: /Telnet target/ })).toBeNull();
  });

  it('shows nothing while the policy is off and the host has no targets', async () => {
    await openHost('admin', { [`GET ${ws}/telnet-policy`]: policy('off'), [`GET ${telnetPath}`]: { status: 200, body: [] } });
    await within(detail()).findByText('10.0.1.5:443');
    await waitFor(() => expect(within(detail()).queryByText('Telnet targets')).toBeNull());
  });

  it('gives operators Open with the policy on, but no add, edit or delete', async () => {
    await openHost('operator', { [`GET ${ws}/telnet-policy`]: policy('on'), [`GET ${telnetPath}`]: { status: 200, body: [t1] } });
    const d = detail();
    expect(await within(d).findByRole('button', { name: 'Open Telnet (unencrypted) on 10.0.0.9:23' })).toBeInTheDocument();
    expect(within(d).queryByRole('button', { name: /Add Telnet target|Edit Telnet|Delete Telnet/ })).toBeNull();
  });

  it('lets admins add, edit and delete targets, showing server refusals as text', async () => {
    const server = await openHost('admin', {
      [`GET ${ws}/telnet-policy`]: policy('on'),
      [`GET ${telnetPath}`]: { status: 200, body: [t1] },
      [`POST ${telnetPath}`]: [
        { status: 422, body: { error: 'The Telnet target\'s address is not allowed.', code: 'denied_address' } },
        { status: 201, body: { ...t1, id: 't2', address: 'pdu-1.lab', port: 2323 } },
      ],
      [`DELETE ${telnetPath}/t1`]: { status: 204 },
    });
    const d = detail();
    await fireEvent.click(await within(d).findByRole('button', { name: 'Add Telnet target' }));
    let dialog = await screen.findByRole('dialog', { name: 'Add a Telnet target to db-01' });
    await fireEvent.input(within(dialog).getByLabelText('Address'), { target: { value: '127.0.0.1' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Add Telnet target' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent("The Telnet target's address is not allowed.");
    expect(server.bodyOf('POST', telnetPath)).toEqual({ address: '127.0.0.1' });
    await fireEvent.input(within(dialog).getByLabelText('Address'), { target: { value: 'pdu-1.lab' } });
    await fireEvent.input(within(dialog).getByLabelText('Port'), { target: { value: '2323' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Add Telnet target' }));
    expect(await within(d).findByText('pdu-1.lab:2323')).toBeInTheDocument();
    expect(server.bodyOf('POST', telnetPath)).toEqual({ address: 'pdu-1.lab', port: 2323 });

    await fireEvent.click(within(d).getByRole('button', { name: 'Delete Telnet target 10.0.0.9:23' }));
    dialog = await screen.findByRole('dialog', { name: 'Delete the Telnet target 10.0.0.9:23?' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete Telnet target' }));
    await waitFor(() => expect(within(d).queryByText('10.0.0.9:23')).toBeNull());
  });

  it('disables Add for admins while the policy is off, with the reason', async () => {
    await openHost('admin', { [`GET ${ws}/telnet-policy`]: policy('off'), [`GET ${telnetPath}`]: { status: 200, body: [t1] } });
    const add = await within(detail()).findByRole('button', { name: 'Add Telnet target' });
    expect(add).toHaveAttribute('aria-disabled', 'true');
    expect(add).toHaveAttribute('title', expect.stringMatching(/Telnet is off/));
    // Delete still works while off; edit does not.
    expect(within(detail()).getByRole('button', { name: 'Delete Telnet target 10.0.0.9:23' })).toBeInTheDocument();
    expect(within(detail()).queryByRole('button', { name: /Edit Telnet/ })).toBeNull();
  });
});

describe('Install SSH key… beside the SSH login', () => {
  it('is offered to an admin and opens the dialog', async () => {
    await openHost('admin');
    await fireEvent.click(within(detail()).getByRole('button', { name: 'Install SSH key…' }));
    expect(await screen.findByRole('dialog', { name: 'Install SSH key on db-01' })).toBeInTheDocument();
  });

  it.each(['operator', 'viewer'])('is not offered to the role %s', async (role) => {
    await openHost(role);
    expect(within(detail()).queryByRole('button', { name: 'Install SSH key…' })).not.toBeInTheDocument();
  });
});
