// The login of one host (R0.13): what is sent for each choice, that a test is
// one attempt when asked, and that nothing typed stays behind.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { settingKeys } from '../workspace/api';
import LoginDialog from './LoginDialog.svelte';

const ws = '/api/workspaces/w1';
const unset = { value: null, source: 'default' };
const settings = (ssh: Record<string, unknown> = {}, over: Record<string, unknown> = {}) => ({
  status: 200,
  body: {
    settings: {},
    resolved: {
      ...Object.fromEntries(settingKeys.map((k) => [k, k.endsWith('_profile') ? { ...unset, name: null } : unset])),
      ssh_credential_profile: { value: 'p1', source: 'folder', folderId: 'f1', path: ['Fra'], name: 'root login', ...ssh },
      ...over,
    },
  },
});
const profiles = {
  status: 200,
  body: {
    profiles: [
      { id: 'p1', name: 'root login', kind: 'ssh', secretType: 'password', username: 'root', revision: 7 },
      { id: 'p2', name: 'deploy key', kind: 'ssh', secretType: 'private_key', username: 'deploy', revision: 1 },
      { id: 'p3', name: 'KVM', kind: 'vnc', secretType: 'password', username: '', revision: 1 },
    ],
  },
};
const usage = (n: number) => ({
  status: 200,
  body: {
    folders: [],
    hosts: [],
    folderTotal: 0,
    hostTotal: 0,
    loginHosts: Array.from({ length: n }, (_, i) => ({ id: `h${i + 1}`, name: `web-0${i + 1}`, inherited: i > 0 })),
    loginTotal: n,
  },
});
const host = {
  status: 200,
  body: {
    host: { id: 'h1', folderId: 'f1', name: 'web-01', notes: '', tags: { own: [], inherited: { value: [], source: 'default' } } },
    endpoints: [
      { id: 'e1', hostId: 'h1', kind: 'ssh', address: '10.0.0.5', port: 22, driver: '' },
      { id: 'e2', hostId: 'h1', kind: 'vnc', address: '10.0.0.5', port: 5900, driver: '', via: 'network' },
    ],
  },
};
const test = `${ws}/hosts/h1/endpoints/e1/login-test`;

afterEach(() => vi.unstubAllGlobals());

async function show(routes: Record<string, Reply | Reply[]> = {}, props: Record<string, unknown> = {}) {
  const server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    [`GET ${ws}/hosts/h1`]: host,
    [`GET ${ws}/hosts/h1/settings`]: settings(),
    [`GET ${ws}/credential-profiles`]: profiles,
    [`GET ${ws}/credential-profiles/p1/usage`]: usage(3),
    ...routes,
  });
  const api = new Api(() => {});
  await api.session();
  const onDone = vi.fn();
  const onClose = vi.fn();
  render(LoginDialog, {
    context: apiContext(api),
    props: { workspace: 'w1', hostId: 'h1', hostName: 'web-01', kind: 'ssh', folder: 'Fra', onDone, onClose, ...props },
  });
  const dialog = await screen.findByRole('dialog');
  await within(dialog).findByText('What do you want to do?');
  return { server, dialog, onDone, onClose, in: within(dialog) };
}
const type = (el: HTMLElement, value: string) => fireEvent.input(el, { target: { value } });

describe('LoginDialog', () => {
  it('starts with a login for this host only when others share the current one', async () => {
    const { in: d, server, onDone } = await show({ [`PUT ${ws}/hosts/h1/login`]: settings({ value: 'p9', source: 'host', name: 'root on web-01' }) });
    expect(d.getByRole('radio', { name: 'Enter another login for this host only' })).toBeChecked();
    // The login in use is not offered as another one.
    expect(d.queryByRole('button', { name: 'Use root login' })).toBeNull();
    await type(d.getByLabelText('Password'), 'n3w');
    await fireEvent.click(d.getByRole('button', { name: 'Save login' }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(server.bodyOf('PUT', `${ws}/hosts/h1/login`)).toEqual({ kind: 'ssh', username: 'root', secretType: 'password', secret: 'n3w' });
    expect(onDone.mock.calls[0][0]).not.toContain('n3w');
  });

  it('names every host before changing the login for all, and sends the revision it showed', async () => {
    const { in: d, server, onDone } = await show({
      [`PATCH ${ws}/credential-profiles/p1`]: { status: 200, body: { ...profiles.body.profiles[0], revision: 8 } },
    });
    await fireEvent.click(d.getByRole('radio', { name: 'Change it for all 3 hosts that use it' }));
    expect(d.getByText(/Used by 3 hosts/)).toBeInTheDocument();
    expect(d.getByText(/^web-03\b/)).toHaveTextContent('web-03 no env, from its folder');
    await type(d.getByLabelText('New password'), 'n3w');
    await fireEvent.click(d.getByRole('button', { name: 'Change for 3 hosts' }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(server.bodyOf('PATCH', `${ws}/credential-profiles/p1`)).toEqual({ secret: 'n3w', revision: 7 });
  });

  it('tests once when asked, says the answer, and never by itself', async () => {
    const { in: d, server } = await show({ [`POST ${test}`]: { status: 200, body: { result: 'refused', message: 'The device refused this login. It was tried once.' } } }, { refused: true });
    expect(d.getByText(/refused the stored login/)).toBeInTheDocument();
    await type(d.getByLabelText('Password'), 'wrong');
    expect(server.writes()).toHaveLength(0);
    await fireEvent.click(d.getByRole('button', { name: 'Test login' }));
    expect(await d.findByText(/It was tried once/)).toBeInTheDocument();
    expect(server.writes()).toHaveLength(1);
    expect(server.bodyOf('POST', test)).toEqual({ kind: 'ssh', username: 'root', secretType: 'password', secret: 'wrong' });
    // Another password makes the answer stale.
    await type(d.getByLabelText('Password'), 'other');
    expect(d.queryByText(/It was tried once/)).toBeNull();
    expect(server.writes()).toHaveLength(1);
  });

  it('assigns a stored login to the folder, and offers to inherit only a host with its own', async () => {
    const { in: d, server, onDone } = await show({ [`PUT ${ws}/hosts/h1/login`]: settings({ value: 'p2', name: 'deploy key' }) });
    expect(d.queryByRole('radio', { name: 'Use the login of its folder' })).toBeNull();
    await fireEvent.click(d.getByRole('radio', { name: 'Use another stored login' }));
    expect(d.queryByRole('option', { name: 'KVM' })).toBeNull();
    await fireEvent.change(d.getByLabelText('Stored login'), { target: { value: 'p2' } });
    await fireEvent.click(d.getByRole('checkbox', { name: 'Use it for the whole folder Fra' }));
    await fireEvent.click(d.getByRole('button', { name: 'Save login' }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(server.bodyOf('PUT', `${ws}/hosts/h1/login`)).toEqual({ kind: 'ssh', profileId: 'p2', forFolder: true });
  });

  it('shows the public half of a key the server made', async () => {
    const made = { id: 'p9', name: 'root on web-01', kind: 'ssh', secretType: 'private_key', username: 'root', publicKey: 'ssh-ed25519 AAAA', revision: 1 };
    const { in: d, server, onDone } = await show({
      [`PUT ${ws}/hosts/h1/login`]: settings({ value: 'p9', source: 'host', name: made.name }),
      [`GET ${ws}/credential-profiles`]: [profiles, { status: 200, body: { profiles: [...profiles.body.profiles, made] } }],
    });
    await fireEvent.change(d.getByLabelText('Log in with'), { target: { value: 'generate' } });
    expect(d.queryByRole('button', { name: 'Test login' })).toBeNull();
    await fireEvent.click(d.getByRole('button', { name: 'Save login' }));
    expect(await screen.findByRole('dialog', { name: /public key/i })).toBeInTheDocument();
    expect(server.bodyOf('PUT', `${ws}/hosts/h1/login`)).toEqual({ kind: 'ssh', username: 'root', secretType: 'private_key', generate: 'ed25519' });
    expect(onDone).not.toHaveBeenCalled();
  });

  it('asks for the consent a VNC password needs on an unproven path', async () => {
    const { in: d, server, onDone } = await show({ [`PUT ${ws}/hosts/h1/login`]: settings() }, { kind: 'vnc', endpointId: 'e2' });
    expect(d.queryByLabelText('User name')).toBeNull();
    await type(d.getByLabelText('Password'), 'screen');
    await fireEvent.click(d.getByRole('checkbox', { name: /without verifying the server/ }));
    await fireEvent.click(d.getByRole('button', { name: 'Save login' }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(server.bodyOf('PUT', `${ws}/hosts/h1/login`)).toEqual({ kind: 'vnc', secretType: 'password', secret: 'screen', endpointId: 'e2', unverified: true });
  });

  it('asks again for a VNC consent that was given for another path', async () => {
    const e = { id: 'e2', hostId: 'h1', kind: 'vnc', address: '10.0.0.5', port: 5900, driver: '', via: 'network', credential: 'p3', credentialUnverified: true };
    const at = (credentialPath: string) => ({ status: 200, body: { ...host.body, endpoints: [{ ...e, credentialPath }] } });
    const vnc = `${ws}/hosts/h1/endpoints/e2/login-test`;
    const { in: d, server } = await show(
      {
        [`GET ${ws}/hosts/h1`]: at('jump:h9'),
        [`GET ${ws}/credential-profiles/p3/usage`]: usage(2),
        [`POST ${vnc}`]: { status: 200, body: { result: 'accepted', message: 'The login works.' } },
      },
      { kind: 'vnc', endpointId: 'e2' },
    );
    expect(d.getByRole('checkbox', { name: /without verifying the server/ })).not.toBeChecked();
    await type(d.getByLabelText('Password'), 'screen');
    await fireEvent.click(d.getByRole('button', { name: 'Test login' }));
    expect(await d.findByText('The login works.')).toBeInTheDocument();
    expect(server.bodyOf('POST', vnc)).not.toHaveProperty('unverified');
  });

  it('says that the SSH user setting names the user', async () => {
    const { in: d, server } = await show({
      [`GET ${ws}/hosts/h1/settings`]: settings({}, { ssh_user: { value: 'deploy', source: 'host' } }),
      [`GET ${ws}/credential-profiles/p1/usage`]: usage(1),
      [`POST ${test}`]: { status: 200, body: { result: 'accepted', message: 'The login works.' } },
    });
    expect(d.getByRole('radio', { name: 'Change the password' })).toBeChecked();
    expect(d.getByText(/gives this host its user name/)).toBeInTheDocument();
    await type(d.getByLabelText('New password'), 'x');
    await fireEvent.click(d.getByRole('button', { name: 'Test login' }));
    expect(await d.findByText('The login works.')).toBeInTheDocument();
    expect(server.bodyOf('POST', test).username).toBe('deploy');
  });
});

describe('a key file', () => {
  const inspect = `${ws}/credential-profiles/inspect-key`;
  const locked = { status: 200, body: { type: 'ssh-ed25519', bits: 256, fingerprint: 'SHA256:abc', comment: 'ops <i>key</i>', locked: true, opened: false } };
  async function keyLogin(routes: Record<string, Reply | Reply[]>) {
    const at = await show(routes);
    await fireEvent.click(await within(at.dialog).findByLabelText('Enter another login for this host only'));
    await fireEvent.input(within(at.dialog).getByLabelText('User name'), { target: { value: 'ops' } });
    await fireEvent.change(within(at.dialog).getByLabelText('Log in with'), { target: { value: 'paste' } });
    return at;
  }
  const load = (dialog: HTMLElement, file: File) => fireEvent.change(dialog.querySelector('input[type=file]')!, { target: { files: [file] } });

  it('shows type and fingerprint first, and asks how a passphrase is kept', async () => {
    const { server, dialog, onDone } = await keyLogin({ [`POST ${inspect}`]: locked, [`PUT ${ws}/hosts/h1/login`]: settings() });
    await load(dialog, new File(['PuTTY-User-Key-File-3: ssh-ed25519'], 'ops.ppk'));
    expect(await within(dialog).findByText('SHA256:abc')).toBeInTheDocument();
    expect(within(dialog).getByText(/ops <i>key<\/i>/)).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Ask for the passphrase once per start')).toBeChecked();
    // Only the vault needs it now.
    await fireEvent.click(within(dialog).getByLabelText('Let the vault protect it'));
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save login' }));
    expect(within(dialog).getByText('Enter the passphrase of the key file.')).toBeInTheDocument();
    await fireEvent.input(within(dialog).getByLabelText('Passphrase of the key'), { target: { value: 'pp-1' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save login' }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(server.bodyOf('PUT', `${ws}/hosts/h1/login`)).toEqual({
      kind: 'ssh',
      username: 'ops',
      secretType: 'private_key',
      secret: 'PuTTY-User-Key-File-3: ssh-ed25519',
      passphrase: 'pp-1',
      keepLocked: false,
    });
  });

  it('saves a locked key without its passphrase, but cannot test it then', async () => {
    const { server, dialog, onDone } = await keyLogin({ [`POST ${inspect}`]: locked, [`PUT ${ws}/hosts/h1/login`]: settings() });
    await load(dialog, new File(['PuTTY-User-Key-File-3: ssh-ed25519'], 'ops.ppk'));
    expect(await within(dialog).findByText(/You can leave it empty/)).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Test login' }));
    expect(await within(dialog).findByText('Enter the passphrase of the key file.')).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save login' }));
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    const body = server.bodyOf('PUT', `${ws}/hosts/h1/login`);
    expect(body).toMatchObject({ keepLocked: true });
    expect(body).not.toHaveProperty('passphrase');
  });

  it('says why a file cannot be used, and stores nothing', async () => {
    const { server, dialog } = await keyLogin({ [`POST ${inspect}`]: { status: 400, body: { error: 'This .ppk file uses Argon2d.' } } });
    await load(dialog, new File([new Uint8Array([0xff, 0xfe, 0x00])], 'bad.ppk'));
    expect(await within(dialog).findByText(/could not be read as text/)).toBeInTheDocument();
    await load(dialog, new File(['PuTTY'], 'ops.ppk'));
    expect(await within(dialog).findByText('This .ppk file uses Argon2d.')).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save login' }));
    expect(server.writes().every((w) => w.path === inspect)).toBe(true);
  });
});
