// What a pane asks for while it connects (R0.19): the passphrase of a locked
// key once for all panes, a login that is stored only when chosen and only
// after it worked, and a host key an admin compares.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { settingKeys } from '../workspace/api';
import Harness from './SshAskHarness.test.svelte';
import { SshAsk } from './ssh-ask.svelte';

const ws = '/api/workspaces/w1';
const place = { workspace: 'w1', hostId: 'h1', hostName: 'web-01', endpointId: 'e1' };
const ticket = 'T'.repeat(43);
const typed = `${ws}/hosts/h1/endpoints/e1/typed-login`;
const open = `${ws}/hosts/h1/ssh-key/open`;
const unset = { value: null, source: 'default' };
const saved = {
  status: 200,
  body: {
    settings: {},
    resolved: {
      ...Object.fromEntries(settingKeys.map((k) => [k, k.endsWith('_profile') ? { ...unset, name: null } : unset])),
      ssh_credential_profile: { value: 'p9', source: 'host', name: 'root on web-01' },
    },
  },
};
const host = {
  status: 200,
  body: { host: { id: 'h1', folderId: 'f1', name: 'web-01', notes: '', tags: { own: [], inherited: { value: [], source: 'default' } } }, endpoints: [] },
};
const hostKey = (over: Record<string, unknown> = {}) => ({
  status: 200,
  body: {
    hostId: 'h1',
    hostName: 'web-01',
    endpointId: 'e1',
    address: '192.0.2.10',
    port: 22,
    state: 'pending',
    pinned: null,
    pending: { type: 'ssh-ed25519', fingerprint: 'SHA256:seen', at: '2026-12-27T10:00:00Z', by: 'u1' },
    sshProfile: null,
    sshUser: '',
    jumpChain: [],
    jumpChainRefused: false,
    chainChanged: false,
    ...over,
  },
});

afterEach(() => vi.unstubAllGlobals());

async function show(code: string, routes: Record<string, Reply | Reply[]> = {}, { admin = true, panes = 1 } = {}) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: operator }, [`GET ${ws}/hosts/h1`]: host, ...routes });
  const api = new Api(() => {});
  await api.session();
  const asks = Array.from({ length: panes }, () => new SshAsk(api, place));
  const retries = asks.map(() => vi.fn());
  asks.forEach((ask, i) =>
    render(Harness, {
      context: apiContext(api),
      props: { admin, ask, code, message: 'The host refused this login.', key_: code === 'key_locked' || code === 'second_password' ? { id: `p1-${code}`, name: 'ops <b>key</b>', ...(code === 'second_password' ? { at: 'jump-ep' } : {}) } : undefined, onRetry: retries[i] },
    }),
  );
  return { server, asks, retries };
}
const input = (label: string, value: string, i = 0) => fireEvent.input(screen.getAllByLabelText(label)[i], { target: { value } });
const click = (name: string, i = 0) => fireEvent.click(screen.getAllByRole('button', { name })[i]);

describe('a locked key', () => {
  it('is opened once for every pane that waits for it', async () => {
    const { server, retries } = await show('key_locked', { [`POST ${open}`]: [{ status: 400, body: { error: 'This passphrase does not open the key.', code: 'key_passphrase' } }, { status: 204 }] }, { panes: 3 });
    expect(screen.getAllByText(/ops <b>key<\/b>/)).toHaveLength(3);
    await input('Passphrase of the key', 'wrong-pass');
    await click('Open key and connect');
    expect(await screen.findByText('This passphrase does not open the key.')).toBeInTheDocument();
    expect(screen.getAllByLabelText('Passphrase of the key')[0]).toHaveValue('');
    retries.forEach((r) => expect(r).not.toHaveBeenCalled());
    await input('Passphrase of the key', 'right-pass');
    await click('Open key and connect');
    await waitFor(() => retries.forEach((r) => expect(r).toHaveBeenCalledTimes(1)));
    expect(server.bodyOf('POST', open)).toEqual({ profileId: 'p1-key_locked', passphrase: 'right-pass' });
    expect(document.body.innerHTML).not.toContain('right-pass');
  });
});

describe('a password after the key', () => {
  it('is typed once for every pane, for the endpoint that asked', async () => {
    const hold = `${ws}/hosts/h1/endpoints/jump-ep/ssh-password`;
    const { server, retries } = await show('second_password', { [`POST ${hold}`]: { status: 204 } }, { panes: 2 });
    await click('Connect');
    expect(await screen.findByText('Enter the password.')).toBeInTheDocument();
    await input('Password after the key “ops <b>key</b>”', 'login-pw');
    await click('Connect');
    await waitFor(() => retries.forEach((r) => expect(r).toHaveBeenCalledTimes(1)));
    expect(server.bodyOf('POST', hold)).toEqual({ profileId: 'p1-second_password', password: 'login-pw' });
    expect(server.writes()).toHaveLength(1);
    expect(document.body.innerHTML).not.toContain('login-pw');
  });

  it('goes with a typed key, and is kept but not stored when that is saved', async () => {
    const login = `${ws}/hosts/h1/login`;
    const hold = `${ws}/hosts/h1/endpoints/e1/ssh-password`;
    const inspect = `${ws}/credential-profiles/inspect-key`;
    const { server, asks, retries } = await show('login_second', {
      [`POST ${inspect}`]: { status: 200, body: { format: 'openssh', type: 'ssh-ed25519', bits: 256, fingerprint: 'SHA256:k', comment: '', locked: false, opened: true } },
      [`POST ${typed}`]: { status: 200, body: { ticket } },
      [`PUT ${login}`]: saved,
      [`POST ${hold}`]: { status: 204 },
    });
    await input('User name', 'root');
    await fireEvent.change(screen.getByLabelText('Log in with'), { target: { value: 'paste' } });
    await fireEvent.click(screen.getByLabelText('Save for this host'));
    await input('Private key', 'KEY');
    await screen.findByText(/SHA256:k/);
    await input('Password after the key, if the server wants one', 'login-pw');
    await click('Connect');
    await waitFor(() => expect(retries[0]).toHaveBeenCalledWith(ticket));
    expect(server.bodyOf('POST', typed)).toEqual({ username: 'root', secretType: 'private_key', secret: 'KEY', password: 'login-pw' });
    expect(await asks[0].connected()).toBe('The login is saved for web-01.');
    expect(JSON.stringify(server.bodyOf('PUT', login))).not.toContain('login-pw');
    expect(server.bodyOf('POST', hold)).toEqual({ profileId: 'p9', password: 'login-pw' });
  });
});

describe('a login that is not stored', () => {
  it('serves one connection, and is not stored for a member', async () => {
    const { server, asks, retries } = await show('no_credential', { [`POST ${typed}`]: { status: 200, body: { ticket } } }, { admin: false });
    expect(screen.queryByLabelText('Save for this host')).toBeNull();
    await input('User name', 'root');
    await input('Password', 'typed-pw');
    await click('Connect');
    await waitFor(() => expect(retries[0]).toHaveBeenCalledWith(ticket));
    expect(server.bodyOf('POST', typed)).toEqual({ username: 'root', secretType: 'password', secret: 'typed-pw' });
    expect(await asks[0].connected()).toBe('');
    expect(server.writes()).toHaveLength(1);
  });

  it('is stored for the folder only after it worked', async () => {
    const login = `${ws}/hosts/h1/login`;
    const { server, asks, retries } = await show('no_credential', { [`POST ${typed}`]: { status: 200, body: { ticket } }, [`PUT ${login}`]: saved });
    await input('User name', 'root');
    await input('Password', 'typed-pw');
    await fireEvent.click(await screen.findByLabelText(/^Save for the folder/));
    await click('Connect');
    await waitFor(() => expect(retries[0]).toHaveBeenCalledWith(ticket));
    expect(server.writes()).toHaveLength(1);
    expect(await asks[0].connected()).toBe('The login is saved for the folder.');
    expect(server.bodyOf('PUT', login)).toEqual({ kind: 'ssh', username: 'root', secretType: 'password', secret: 'typed-pw', forFolder: true });
    expect(await asks[0].connected()).toBe('');
  });

  it('is forgotten when the host refuses it', async () => {
    const { server, asks, retries } = await show('login_refused', { [`POST ${typed}`]: { status: 200, body: { ticket } } });
    expect(screen.getByRole('alert')).toHaveTextContent('The host refused this login.');
    await input('User name', 'root');
    await input('Password', 'typed-pw');
    await fireEvent.click(screen.getByLabelText('Save for this host'));
    await click('Connect');
    await waitFor(() => expect(retries[0]).toHaveBeenCalled());
    asks[0].drop();
    expect(await asks[0].connected()).toBe('');
    expect(server.writes()).toHaveLength(1);
  });

  it('takes a key file with its passphrase for this time only', async () => {
    const { server, retries } = await show('no_credential', { [`POST ${typed}`]: { status: 200, body: { ticket } } }, { admin: false });
    await input('User name', 'root');
    await fireEvent.change(screen.getByLabelText('Log in with'), { target: { value: 'paste' } });
    expect(within(screen.getByLabelText('Log in with')).queryByText(/made by Lumarack/)).toBeNull();
    await input('Private key', 'KEY');
    await input('Passphrase of the key, if it has one', 'pp-1');
    await click('Connect');
    await waitFor(() => expect(retries[0]).toHaveBeenCalledWith(ticket));
    expect(server.bodyOf('POST', typed)).toEqual({ username: 'root', secretType: 'private_key', secret: 'KEY', passphrase: 'pp-1' });
  });
});

describe('an unconfirmed host key', () => {
  const confirm = `${ws}/hosts/h1/endpoints/e1/host-key/confirm`;
  const read = `GET ${ws}/hosts/h1/endpoints/e1/host-key`;
  it('is shown to an admin, who confirms what was shown', async () => {
    const { server, retries } = await show('host_key_unconfirmed', { [read]: hostKey(), [`POST ${confirm}`]: { status: 204 } });
    expect(await screen.findByText('SHA256:seen')).toBeInTheDocument();
    expect(retries[0]).not.toHaveBeenCalled();
    await click('It is the same: confirm and connect');
    await waitFor(() => expect(retries[0]).toHaveBeenCalledWith());
    expect(server.bodyOf('POST', confirm)).toEqual({ fingerprint: 'SHA256:seen' });
  });

  it('cannot be confirmed by others, nor in place of a confirmed one', async () => {
    await show('host_key_unconfirmed', { [read]: hostKey() }, { admin: false });
    expect(await screen.findByText('A workspace admin must compare and confirm it.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /confirm and connect/ })).toBeNull();
    document.body.innerHTML = '';
    const { server } = await show('host_key_unconfirmed', {
      [read]: hostKey({ state: 'changed', pinned: { type: 'ssh-ed25519', fingerprint: 'SHA256:old', at: '2026-12-27T10:00:00Z', by: 'u1' } }),
    });
    expect(await screen.findByText('The host refused this login.')).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 30));
    expect(server.writes()).toHaveLength(0);
    expect(screen.queryByRole('button', { name: /confirm and connect/ })).toBeNull();
  });
});
