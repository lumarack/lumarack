// Installing an SSH key (R0.14): which keys fit, what is sent, the prod
// confirmation, every answer, and that the login changes only on request.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { settingKeys, type Endpoint } from '../workspace/api';
import InstallKeyDialog from './InstallKeyDialog.svelte';

const ws = '/api/workspaces/w1';
const at = (ep: string) => `${ws}/hosts/h1/endpoints/${ep}/key-install`;
const profilesPath = `${ws}/credential-profiles`;
const endpoint = (id: string, port: number): Endpoint => ({ id, kind: 'ssh', address: '10.0.0.5', port, driver: '' });

const plan = (over: Record<string, unknown> = {}): Reply => ({
  status: 200,
  body: {
    username: 'root',
    anyUser: false,
    profile: { id: 'p1', name: 'root password', secretType: 'password' },
    host: 'web-01',
    address: '10.0.0.5',
    port: 22,
    jumps: 0,
    prod: false,
    ...over,
  },
});
const profile = (id: string, name: string, username: string, secretType = 'private_key', kind = 'ssh') => ({
  id,
  name,
  kind,
  secretType,
  username,
  revision: 1,
});
const stored = [
  profile('p1', 'root password', 'root', 'password'),
  profile('p2', 'ops key', 'root'),
  profile('p3', 'deploy key', 'deploy'),
  profile('p4', 'bmc login', 'root', 'password', 'bmc'),
];
const list = (p = stored): Reply => ({ status: 200, body: { profiles: p } });
const installed = (result = 'accepted', state = 'added'): Reply => ({
  status: 200,
  body: { state, fingerprint: 'SHA256:abc', test: { result, message: `message ${result}` } },
});
const saved: Reply = {
  status: 200,
  body: {
    settings: {},
    resolved: Object.fromEntries(
      settingKeys.map((k) => [k, { value: null, source: 'default', ...(k.endsWith('_profile') ? { name: null } : {}) }]),
    ),
  },
};
const created: Reply = { status: 201, body: profile('p9', 'root key on web-01', 'root') };

afterEach(() => vi.unstubAllGlobals());

async function show(routes: Record<string, Reply | Reply[]> = {}, endpoints = [endpoint('e1', 22)]) {
  const server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    [`GET ${at('e1')}`]: plan(),
    [`GET ${profilesPath}`]: list(),
    [`POST ${at('e1')}`]: installed(),
    [`POST ${profilesPath}`]: created,
    [`PUT ${ws}/hosts/h1/login`]: saved,
    ...routes,
  });
  const api = new Api(() => {});
  await api.session();
  const on = { onSwitched: vi.fn(), onLogin: vi.fn(), onHostKey: vi.fn(), onClose: vi.fn() };
  render(InstallKeyDialog, {
    props: { workspace: 'w1', hostId: 'h1', hostName: 'web-01', environment: 'lab', endpoints, ...on },
    context: apiContext(api),
  });
  return { server, ...on };
}

const dialog = () => screen.getByRole('dialog', { name: 'Install SSH key on web-01' });
const click = (name: string) => fireEvent.click(within(dialog()).getByRole('button', { name }));
const toKeys = async () => fireEvent.click(await within(dialog()).findByRole('button', { name: 'Choose a key' }));
const options = () => within(within(dialog()).getByLabelText('Stored key')).getAllByRole('option').map((o) => o.textContent);
const installStored = async () => {
  await toKeys();
  await click('Install key');
};

describe('install SSH key', () => {
  it('previews who gets the key and by which login', async () => {
    const { server } = await show({ [`GET ${at('e1')}`]: plan({ jumps: 2 }) });
    await within(dialog()).findByRole('button', { name: 'Choose a key' });
    const text = dialog().textContent!.replace(/\s+/g, ' ');
    expect(text).toContain('The key goes to the user root on web-01 at 10.0.0.5:22, through 2 jump hosts.');
    expect(text).toContain('logs in with the saved login root password');
    expect(text).toContain('Nothing else in the file changes.');
    expect(within(dialog()).getByText('lab')).toHaveClass('lr-env--lab');
    expect(server.writes()).toHaveLength(0);
  });

  it('lets the user choose among several endpoints', async () => {
    const { server } = await show({ [`GET ${at('e2')}`]: plan({ username: 'deploy', port: 2222 }) }, [
      endpoint('e1', 22),
      endpoint('e2', 2222),
    ]);
    await fireEvent.change(within(dialog()).getByLabelText('SSH endpoint'), { target: { value: 'e2' } });
    await waitFor(() => expect(dialog()).toHaveTextContent('user deploy'));
    expect(server.calls.some((r) => r.path === at('e2'))).toBe(true);
  });

  it.each([
    ['no_credential', 'No usable SSH login is stored for this host.', 'Enter login', 'onLogin'],
    ['host_key_unconfirmed', 'The host key is not confirmed.', 'Show host key', 'onHostKey'],
  ] as const)('shows the refusal %s with a way back', async (code, error, button, called) => {
    const view = await show({ [`GET ${at('e1')}`]: { status: 502, body: { error, code } } });
    expect(await within(dialog()).findByRole('alert')).toHaveTextContent(error);
    await click(button);
    expect(view[called]).toHaveBeenCalledWith('e1');
  });

  it('offers only SSH keys of the same user', async () => {
    await show();
    await toKeys();
    expect(options()).toEqual(['Choose a key', 'ops key (user root)']);
  });

  it('offers keys of any user when the host sets its own', async () => {
    await show({ [`GET ${at('e1')}`]: plan({ anyUser: true }) });
    await toKeys();
    expect(options()).toEqual(['Choose a key', 'ops key (user root)', 'deploy key']);
  });

  it('installs nothing for a held Enter, or one on a field', async () => {
    await show();
    await fireEvent.click(await screen.findByRole('button', { name: 'Choose a key' }));
    const button = await screen.findByRole('button', { name: 'Install key' });
    // fireEvent answers false when the browser's own submit was prevented.
    expect(await fireEvent.keyDown(screen.getAllByRole('radio')[0], { key: 'Enter' })).toBe(false);
    expect(await fireEvent.keyDown(button, { key: 'Enter', repeat: true })).toBe(false);
    expect(await fireEvent.keyDown(button, { key: 'Enter' })).toBe(true);
  });

  it('asks for a stored key to be chosen', async () => {
    const { server } = await show({ [`GET ${at('e1')}`]: plan({ anyUser: true }) });
    await installStored();
    expect(within(dialog()).getByRole('alert')).toHaveTextContent('Choose a key credential.');
    expect(server.writes()).toHaveLength(0);
  });

  it('keeps a generated credential after a failure and does not make another', async () => {
    const error = 'The host does not offer SFTP, which is needed to install a key. Nothing was written.';
    const { server } = await show({
      [`GET ${profilesPath}`]: list([stored[0]]),
      [`POST ${at('e1')}`]: [{ status: 502, body: { error, code: 'sftp_refused' } }, installed()],
    });
    await toKeys();
    expect(within(dialog()).getByLabelText('Credential name')).toHaveValue('root key on web-01');
    expect(within(dialog()).getByLabelText('Key type')).toHaveValue('ed25519');
    expect(within(dialog()).queryByLabelText('Log in with')).not.toBeInTheDocument();
    await click('Install key');
    expect(await within(dialog()).findByRole('alert')).toHaveTextContent(error);
    expect(dialog()).toHaveTextContent('is kept under Credential profiles');
    expect(within(dialog()).getByLabelText('Stored key')).toHaveValue('p9');
    expect(server.bodyOf('POST', profilesPath)).toEqual({
      name: 'root key on web-01',
      kind: 'ssh',
      secretType: 'private_key',
      username: 'root',
      generate: 'ed25519',
    });
    await click('Install key');
    await within(dialog()).findByText('SHA256:abc');
    expect(server.writes().filter((r) => r.path === profilesPath)).toHaveLength(1);
    expect(server.writes().filter((r) => r.path === at('e1'))).toHaveLength(2);
  });

  it('confirms a prod host by its name, before anything is written', async () => {
    const { server } = await show({ [`GET ${at('e1')}`]: plan({ prod: true }), [`GET ${profilesPath}`]: list([stored[0]]) });
    await toKeys();
    expect(within(dialog()).getByText('prod')).toHaveClass('lr-env--prod');
    await click('Continue');
    expect(within(dialog()).getByRole('button', { name: 'Install key' })).toBeDisabled();
    expect(server.writes()).toHaveLength(0);
    await fireEvent.input(within(dialog()).getByLabelText('Type the host name to confirm'), { target: { value: 'web-01' } });
    await click('Install key');
    await within(dialog()).findByText('SHA256:abc');
    expect(server.bodyOf('POST', at('e1'))).toEqual({ profileId: 'p9', username: 'root', confirm: 'prod' });
  });

  it.each([
    ['added', 'The key was added'],
    ['present', 'Nothing was written.'],
    ['restricted', 'Lumarack did not change'],
  ])('says what happened for the state %s', async (state, words) => {
    const { server } = await show({ [`POST ${at('e1')}`]: installed('accepted', state) });
    await installStored();
    await within(dialog()).findByText('SHA256:abc');
    expect(dialog().textContent!.replace(/\s+/g, ' ')).toContain(words);
    expect(server.bodyOf('POST', at('e1'))).toEqual({ profileId: 'p2', username: 'root' });
  });

  it('switches the login only after an accepted test and a click', async () => {
    const { server, onSwitched } = await show();
    await installStored();
    const use = await within(dialog()).findByRole('button', { name: 'Use this key for this host' });
    expect(dialog()).toHaveTextContent('old login stays saved under Credential profiles');
    expect(server.writes().some((r) => r.method === 'PUT')).toBe(false);
    await fireEvent.click(use);
    await waitFor(() => expect(onSwitched).toHaveBeenCalled());
    expect(server.bodyOf('PUT', `${ws}/hosts/h1/login`)).toEqual({ kind: 'ssh', profileId: 'p2' });
  });

  it('keeps the current login on request', async () => {
    const { server, onClose } = await show();
    await installStored();
    fireEvent.click(await within(dialog()).findByRole('button', { name: 'Keep the current login' }));
    expect(onClose).toHaveBeenCalled();
    expect(server.writes().some((r) => r.method === 'PUT')).toBe(false);
  });

  it.each(['refused', 'unclear'])('does not offer the switch after a %s test', async (result) => {
    const { server } = await show({ [`POST ${at('e1')}`]: installed(result) });
    await installStored();
    await within(dialog()).findByText(new RegExp(`message ${result}`));
    expect(dialog()).toHaveTextContent('login was not changed, so nobody is locked out');
    expect(dialog()).toHaveTextContent('PubkeyAuthentication');
    expect(within(dialog()).queryByRole('button', { name: 'Use this key for this host' })).not.toBeInTheDocument();
    expect(server.writes().some((r) => r.method === 'PUT')).toBe(false);
  });

  it('shows the server refusing too many tries', async () => {
    const error = 'A login test for this endpoint is already running.';
    await show({ [`POST ${at('e1')}`]: { status: 429, body: { error } } });
    await installStored();
    expect(await within(dialog()).findByRole('alert')).toHaveTextContent(error);
  });

  it('reads the preview again when the login changed meanwhile', async () => {
    const error = "The host's login changed meanwhile, so nothing was written. Look at the preview again.";
    const { server } = await show({ [`POST ${at('e1')}`]: { status: 409, body: { error, code: 'login_changed' } } });
    await installStored();
    expect(await within(dialog()).findByRole('alert')).toHaveTextContent(error);
    await within(dialog()).findByRole('button', { name: 'Choose a key' });
    expect(server.calls.filter((r) => r.method === 'GET' && r.path === at('e1'))).toHaveLength(2);
  });

  it('shows the server refusing the switch', async () => {
    const error = 'Only workspace admins can change which credential profile a host uses.';
    const { onSwitched } = await show({ [`PUT ${ws}/hosts/h1/login`]: { status: 403, body: { error } } });
    await installStored();
    await fireEvent.click(await within(dialog()).findByRole('button', { name: 'Use this key for this host' }));
    expect(await within(dialog()).findByRole('alert')).toHaveTextContent(error);
    expect(onSwitched).not.toHaveBeenCalled();
  });
});

describe('the focus while the preview is read', () => {
  it('does not rest on the close button, so Enter cannot close the dialog', async () => {
    let answer!: (r: Response) => void;
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string) =>
        path.endsWith('/key-install')
          ? new Promise<Response>((r) => (answer = r))
          : Promise.resolve(new Response(JSON.stringify({ profiles: [] }), { headers: { 'Content-Type': 'application/json' } })),
      ),
    );
    const onClose = vi.fn();
    render(InstallKeyDialog, {
      props: {
        workspace: 'w1',
        hostId: 'h1',
        hostName: 'web-01',
        environment: null,
        endpoints: [endpoint('e1', 22)],
        onSwitched: vi.fn(),
        onLogin: vi.fn(),
        onHostKey: vi.fn(),
        onClose,
      },
      context: apiContext(new Api(() => {})),
    });
    const waiting = await screen.findByText('Reading what would be changed…');
    await waitFor(() => expect(waiting).toHaveFocus());
    expect(screen.getByRole('button', { name: 'Close dialog' })).not.toHaveFocus();
    // Once read, the focus moves on to the step's own button, not to a way out.
    const body = (plan() as { body: unknown }).body;
    answer(new Response(JSON.stringify(body), { headers: { 'Content-Type': 'application/json' } }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Choose a key' })).toHaveFocus());
    expect(onClose).not.toHaveBeenCalled();
  });
});
