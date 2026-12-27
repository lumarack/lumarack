// The New host dialog (U1): one request for the host and its parts,
// inheritance shown with its source, profiles by name with T45 respected,
// paste to fill, refusals placed, and Create another.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { settingsContext, UserSettings } from '../settings/store.svelte';
import { settingKeys } from './api';
import NewHostDialog from './NewHostDialog.svelte';

const ws = '/api/workspaces/w1';
const unset = { value: null, source: 'default' };
const fromFra = (value: unknown, name?: string) => ({
  value,
  source: 'folder',
  folderId: 'f1',
  path: ['Frankfurt'],
  ...(name !== undefined ? { name } : {}),
});
const folderSettings = {
  status: 200,
  body: {
    settings: {},
    resolved: {
      ...Object.fromEntries(settingKeys.map((k) => [k, k.endsWith('_profile') ? { ...unset, name: null } : unset])),
      environment: fromFra('prod'),
      ssh_credential_profile: fromFra('p1', 'DC1 root key'),
    },
  },
};
const profiles = {
  status: 200,
  body: {
    profiles: [
      { id: 'p1', name: 'DC1 root key', kind: 'ssh', secretType: 'private_key', username: 'root' },
      { id: 'p2', name: 'DC1 iDRAC', kind: 'bmc', secretType: 'password', username: 'root' },
    ],
  },
};
const created = (over: Record<string, unknown> = {}) => ({
  status: 201,
  body: { id: 'h9', folderId: 'f1', name: 'web-01', notes: '', endpoints: [], tags: [], ...over },
});

afterEach(() => vi.unstubAllGlobals());

async function show(role: 'admin' | 'operator', routes: Record<string, Reply | Reply[]> = {}, telnetPolicy: 'on' | 'off' | null = null) {
  const server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    [`GET ${ws}/credential-profiles`]: profiles,
    [`GET ${ws}/folders/f1/settings`]: folderSettings,
    ...routes,
  });
  const api = new Api(() => {});
  await api.session();
  const onCreated = vi.fn();
  const onClose = vi.fn();
  render(NewHostDialog, {
    context: apiContext(api),
    props: {
      workspace: { id: 'w1', role },
      folders: [{ id: 'f1', path: ['Frankfurt'] }],
      folderId: 'f1',
      hosts: [{ id: 'h2', name: 'bastion' }],
      hostName: (id: string) => (id === 'h2' ? 'bastion' : undefined),
      telnetPolicy,
      onCreated,
      onClose,
    },
  });
  const dialog = screen.getByRole('dialog', { name: 'New host' });
  await within(dialog).findAllByText('prod, from Frankfurt');
  return { server, dialog, onCreated, onClose };
}

const field = (dialog: HTMLElement, label: string) => within(dialog).getByLabelText(label);
const type = (el: HTMLElement, value: string) => fireEvent.input(el, { target: { value } });

describe('NewHostDialog', () => {
  it('starts on the name in the selected folder and shows what the host inherits', async () => {
    const { dialog } = await show('admin');
    expect(document.activeElement).toBe(field(dialog, 'Name'));
    expect(field(dialog, 'Folder')).toHaveDisplayValue('Frankfurt');
    expect(field(dialog, 'Environment')).toHaveDisplayValue('Inherit');
    expect(within(dialog).getByText('DC1 root key, from Frankfurt')).toBeInTheDocument();
    expect(within(dialog).getByText('14, the default')).toBeInTheDocument();
    // Profiles by name, with the user name when the name does not say it.
    expect(within(field(dialog, 'SSH key or password')).getByRole('option', { name: 'DC1 root key' })).toBeInTheDocument();
    expect(dialog.textContent).not.toContain('root@');
  });

  it('creates the host with its endpoints, tags and own settings in one request', async () => {
    const { server, dialog, onCreated } = await show('admin', {
      [`POST ${ws}/hosts`]: created({ endpoints: [{ id: 'e1', hostId: 'h9', kind: 'ssh', address: '10.0.0.5', port: 22, driver: '' }] }),
    });
    await type(field(dialog, 'Name'), 'web-01');
    await type(field(dialog, 'ssh address'), '10.0.0.5');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Add BMC' }));
    await type(field(dialog, 'bmc address'), '10.0.1.5');
    await fireEvent.change(field(dialog, 'BMC driver'), { target: { value: 'idrac' } });
    await fireEvent.change(field(dialog, 'BMC login'), { target: { value: 'p2' } });
    await type(field(dialog, 'Terminal font size'), '18');
    await type(field(dialog, 'Tags'), 'role:web');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    await waitFor(() => expect(onCreated).toHaveBeenCalledWith(expect.objectContaining({ id: 'h9' }), false));
    expect(server.writes()).toHaveLength(1);
    expect(server.bodyOf('POST', `${ws}/hosts`)).toEqual({
      name: 'web-01',
      folderId: 'f1',
      endpoints: [
        { kind: 'ssh', address: '10.0.0.5', port: 0, driver: '' },
        { kind: 'bmc', address: '10.0.1.5', port: 0, driver: 'idrac' },
      ],
      tags: ['role:web'],
      // The inherited environment and SSH profile are not copied.
      settings: { bmc_credential_profile: 'p2', terminal_font_size: 18 },
    });
  });

  it('shows a non-admin the inherited profiles read-only with the reason, and sends none (T45)', async () => {
    const { server, dialog } = await show('operator', { [`POST ${ws}/hosts`]: created() });
    const ssh = field(dialog, 'SSH key or password');
    expect(ssh).toHaveAttribute('readonly');
    expect(ssh).toHaveValue('DC1 root key');
    // The BMC login appears with a BMC endpoint.
    expect(within(dialog).queryByLabelText('BMC login')).toBeNull();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Add BMC' }));
    expect(field(dialog, 'BMC login')).toHaveValue('None');
    expect(within(dialog).getAllByText(/Only workspace admins can change credential profiles\./)).toHaveLength(2);
    await type(field(dialog, 'Name'), 'web-01');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    await waitFor(() => expect(server.writes()).toHaveLength(1));
    expect(server.bodyOf('POST', `${ws}/hosts`)).toEqual({ name: 'web-01', folderId: 'f1' });
  });

  it('fills the fields from a pasted user@host:port, locally', async () => {
    const { server, dialog } = await show('admin');
    const address = field(dialog, 'ssh address');
    const data = { getData: () => 'deploy@10.0.0.5:2222' };
    await fireEvent.paste(address, { clipboardData: data });
    expect(address).toHaveValue('10.0.0.5');
    expect(field(dialog, 'ssh port')).toHaveValue('2222');
    expect(field(dialog, 'SSH user')).toHaveValue('deploy');
    expect(field(dialog, 'Name')).toHaveValue('10.0.0.5');
    expect(server.writes()).toHaveLength(0);
  });

  it('checks fields before sending and puts the server refusal at its endpoint', async () => {
    const { server, dialog } = await show('admin', {
      [`POST ${ws}/hosts`]: {
        status: 400,
        body: { error: 'Endpoint 1: The address must be an IP address or DNS name, not loopback, link-local or multicast.', part: 'endpoints[0]' },
      },
    });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    expect(within(dialog).getByText('Give the host a name.')).toBeInTheDocument();
    expect(field(dialog, 'Name')).toHaveAttribute('aria-invalid', 'true');
    expect(server.writes()).toHaveLength(0);

    await type(field(dialog, 'Name'), 'web-01');
    await type(field(dialog, 'ssh address'), '127.0.0.1');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    const msg = await within(dialog).findByText(/^The address must be an IP address/);
    expect(field(dialog, 'ssh address')).toHaveAttribute('aria-invalid', 'true');
    expect(field(dialog, 'ssh address').getAttribute('aria-describedby')).toBe(msg.id);
  });

  it('stays open for another host with the folder and settings kept', async () => {
    const { server, dialog, onCreated } = await show('admin', {
      [`POST ${ws}/hosts`]: [created(), created({ id: 'h10', name: 'web-02' })],
    });
    await fireEvent.click(within(dialog).getByRole('checkbox', { name: 'Create another' }));
    await fireEvent.change(field(dialog, 'Environment'), { target: { value: 'lab' } });
    await type(field(dialog, 'Name'), 'web-01');
    await type(field(dialog, 'ssh address'), '10.0.0.5');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    expect(await within(dialog).findByText('Created web-01.')).toBeInTheDocument();
    expect(onCreated).toHaveBeenCalledWith(expect.objectContaining({ id: 'h9' }), true);
    expect(field(dialog, 'Name')).toHaveValue('');
    expect(field(dialog, 'ssh address')).toHaveValue('');
    expect(field(dialog, 'Environment')).toHaveDisplayValue('lab');
    expect(document.activeElement).toBe(field(dialog, 'Name'));
    await type(field(dialog, 'Name'), 'web-02');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    await waitFor(() => expect(onCreated).toHaveBeenCalledTimes(2));
    expect(server.bodyOf('POST', `${ws}/hosts`)).toEqual({ name: 'web-02', folderId: 'f1', settings: { environment: 'lab' } });
  });

  it('asks for the VNC consent again for another address, path or host', async () => {
    const vnc = { id: 'p9', name: 'screen', kind: 'vnc', secretType: 'password', username: '' };
    const { server, dialog, onCreated } = await show('admin', {
      [`GET ${ws}/credential-profiles`]: { status: 200, body: { profiles: [vnc] } },
      [`POST ${ws}/hosts`]: [created(), created({ id: 'h10', name: 'b' })],
    });
    const consent = () => within(dialog).getByRole('checkbox', { name: /without verifying/ });
    await fireEvent.click(within(dialog).getByRole('checkbox', { name: 'Create another' }));
    await fireEvent.click(within(dialog).getByRole('button', { name: /VNC/ }));
    await type(field(dialog, 'Name'), 'a');
    await type(field(dialog, 'vnc address'), '10.0.0.5');
    await fireEvent.change(field(dialog, 'Stored password'), { target: { value: 'p9' } });
    await fireEvent.click(consent());
    expect(consent()).toBeChecked();
    await type(field(dialog, 'vnc address'), '10.0.0.6');
    expect(consent()).not.toBeChecked();
    await fireEvent.click(consent());
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    await waitFor(() => expect(onCreated).toHaveBeenCalledTimes(1));
    const sent = () => (server.bodyOf('POST', `${ws}/hosts`) as { endpoints: object[] }).endpoints[0];
    expect(sent()).toMatchObject({ credential: 'p9', credentialUnverified: true });
    await type(field(dialog, 'Name'), 'b');
    await type(field(dialog, 'vnc address'), '10.0.0.7');
    expect(consent()).not.toBeChecked();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    await waitFor(() => expect(onCreated).toHaveBeenCalledTimes(2));
    expect(sent()).not.toHaveProperty('credentialUnverified');
  });

  it('offers to enter a login when none exists, and shows no secret field before that', async () => {
    const { dialog } = await show('admin', { [`GET ${ws}/credential-profiles`]: { status: 200, body: { profiles: [] } } });
    expect(within(field(dialog, 'SSH key or password')).getByRole('option', { name: 'Enter a user name and password or key…' })).toBeInTheDocument();
    expect(dialog.querySelector('input[type="password"]')).toBeNull();
  });

  it('sends a typed login once with the host, instead of an SSH user', async () => {
    const { server, dialog, onCreated } = await show('admin', { [`POST ${ws}/hosts`]: created() });
    await type(field(dialog, 'Name'), 'web-01');
    await type(field(dialog, 'SSH user'), 'deploy');
    await fireEvent.change(field(dialog, 'SSH key or password'), { target: { value: 'new' } });
    // The user name moves into the login; there is one place for it.
    expect(within(dialog).queryByLabelText('SSH user')).toBeNull();
    expect(field(dialog, 'User name')).toHaveValue('deploy');
    // Without a password nothing is sent.
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    expect(await within(dialog).findByText('Enter the password.')).toBeInTheDocument();
    expect(server.writes()).toHaveLength(0);
    await type(field(dialog, 'Password'), 'typed-s3cret');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    await waitFor(() => expect(onCreated).toHaveBeenCalled());
    expect(server.bodyOf('POST', `${ws}/hosts`)).toEqual({
      name: 'web-01',
      folderId: 'f1',
      logins: [{ kind: 'ssh', username: 'deploy', secretType: 'password', secret: 'typed-s3cret' }],
    });
  });

  it('offers a stored login with the same user name instead of another copy', async () => {
    const { dialog } = await show('admin');
    await fireEvent.change(field(dialog, 'SSH key or password'), { target: { value: 'new' } });
    await type(field(dialog, 'User name'), 'root');
    await fireEvent.click(await within(dialog).findByRole('button', { name: 'Use DC1 root key' }));
    expect(field(dialog, 'SSH key or password')).toHaveValue('p1');
    expect(within(dialog).queryByLabelText('User name')).toBeNull();
  });

  it('keeps what was typed when the server refuses the login', async () => {
    const { dialog } = await show('admin', {
      [`POST ${ws}/credential-profiles/inspect-key`]: { status: 200, body: { type: 'ssh-ed25519', bits: 256, fingerprint: 'SHA256:abc', comment: '', locked: false, opened: true } },
      [`POST ${ws}/hosts`]: { status: 400, body: { error: 'Login: The private key is not valid.', part: 'logins[0]' } },
    });
    await type(field(dialog, 'Name'), 'web-01');
    await fireEvent.change(field(dialog, 'SSH key or password'), { target: { value: 'new' } });
    await type(field(dialog, 'User name'), 'deploy');
    await fireEvent.change(field(dialog, 'Log in with'), { target: { value: 'paste' } });
    await type(field(dialog, 'Private key'), 'nonsense');
    await within(dialog).findByText('SHA256:abc');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    expect(await within(dialog).findByText('The private key is not valid.')).toBeInTheDocument();
    expect(field(dialog, 'Private key')).toHaveValue('nonsense');
  });

  it('closes on Escape without sending anything', async () => {
    const { server, dialog, onClose } = await show('admin');
    await fireEvent.keyDown(dialog, { key: 'Escape' });
    expect(onClose).toHaveBeenCalled();
    expect(server.writes()).toHaveLength(0);
  });
});

describe('NewHostDialog Telnet targets (T9.7)', () => {
  const telnetPath = `${ws}/hosts/h9/telnet`;

  it('creates the admin\'s Telnet targets after the host, and lists the ones refused', async () => {
    const { server, dialog, onCreated } = await show(
      'admin',
      {
        [`POST ${ws}/hosts`]: created(),
        [`POST ${telnetPath}`]: [
          { status: 201, body: { id: 't1', hostId: 'h9', address: '10.0.0.9', port: 23, createdAt: '' } },
          { status: 422, body: { error: 'The address is not allowed.', code: 'denied_address' } },
        ],
      },
      'on',
    );
    await type(field(dialog, 'Name'), 'web-01');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Remove endpoint 1 (ssh)' }));
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Add Telnet target' }));
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Add Telnet target' }));
    await type(field(dialog, 'Telnet address 1'), '10.0.0.9');
    await type(field(dialog, 'Telnet address 2'), '127.0.0.1');
    await type(field(dialog, 'Telnet port 2'), '2323');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Create host' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(
      'Created web-01, but these Telnet targets were not added: 127.0.0.1:2323: The address is not allowed.',
    );
    // The dialog stays open to say so.
    expect(onCreated).toHaveBeenCalledWith(expect.objectContaining({ id: 'h9' }), true);
    const posts = server.calls.filter((c) => c.method === 'POST' && c.path === telnetPath).map((c) => JSON.parse(String(c.init.body)));
    expect(posts).toEqual([{ address: '10.0.0.9' }, { address: '127.0.0.1', port: 2323 }]);
  });

  it('offers no Telnet section to operators, or while the policy is off', async () => {
    let { dialog } = await show('operator', {}, 'on');
    expect(within(dialog).queryByRole('button', { name: 'Add Telnet target' })).toBeNull();
    document.body.innerHTML = '';
    ({ dialog } = await show('admin', {}, 'off'));
    expect(within(dialog).queryByRole('button', { name: 'Add Telnet target' })).toBeNull();
    expect(within(dialog).getByText(/Telnet is off in this workspace/)).toHaveTextContent('Turn it on in Workspace settings');
    expect(within(dialog).getByRole('link', { name: 'Workspace settings' })).toHaveAttribute('href', '/workspace-settings?w=w1#telnet');
  });
});

describe('NewHostDialog, the simpler form (R0.10)', () => {
  it('warns about a taken name and adds it as a copy', async () => {
    const { server, dialog } = await show('admin', { [`POST ${ws}/hosts`]: created({ name: 'bastion (copy)' }) });
    await type(field(dialog, 'Name'), 'Bastion');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Add as copy' }));
    await waitFor(() => expect(server.writes()).toHaveLength(1));
    expect(server.bodyOf('POST', `${ws}/hosts`)).toEqual({ name: 'Bastion', folderId: 'f1', asCopy: true });
  });

  it('tests an address with no credential and shows the key it offered', async () => {
    const { server, dialog } = await show('admin', {
      [`POST ${ws}/connection-test`]: { status: 200, body: { fingerprint: 'SHA256:abc', keyType: 'ssh-ed25519', otherKeyThan: ['db1'] } },
    });
    await type(field(dialog, 'ssh address'), '10.0.0.5');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Test connection of endpoint 1' }));
    expect(await within(dialog).findByText('SHA256:abc')).toBeInTheDocument();
    expect(server.bodyOf('POST', `${ws}/connection-test`)).toEqual({ kind: 'ssh', address: '10.0.0.5', port: 22, jumpHostId: '' });
    expect(within(dialog).getByText('db1 at this address has another key.')).toBeInTheDocument();
    // A changed address drops the answer.
    await type(field(dialog, 'ssh address'), '10.0.0.6');
    expect(within(dialog).queryByText('SHA256:abc')).toBeNull();
  });
});

describe('the user’s defaults for a new host', () => {
  it('takes the environment, and the folder when none is selected', async () => {
    fakeServer({ [`GET ${ws}/credential-profiles`]: profiles, [`GET ${ws}/folders/f1/settings`]: folderSettings });
    const settings = new UserSettings(null);
    settings.values = { newHostEnvironment: 'lab', newHostFolders: { w1: 'f1' } };
    render(NewHostDialog, {
      context: new Map<symbol, unknown>([...apiContext(new Api(() => {})), ...settingsContext(settings)]),
      props: {
        workspace: { id: 'w1', role: 'operator' },
        folders: [{ id: 'f1', path: ['Frankfurt'] }],
        folderId: null,
        hosts: [],
        hostName: () => undefined,
        onCreated: vi.fn(),
        onClose: vi.fn(),
      },
    });
    const dialog = screen.getByRole('dialog', { name: 'New host' });
    expect(field(dialog, 'Folder')).toHaveDisplayValue('Frankfurt');
    expect(field(dialog, 'Environment')).toHaveDisplayValue('lab');
  });
});
