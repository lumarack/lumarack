import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import NoWorkspace from '../components/NoWorkspace.svelte';
import { admin, fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext, type Shell } from '../shell';
import Admin from './Admin.svelte';
import Users from './Users.svelte';
import Workspaces from './Workspaces.svelte';

const shell = (over: Partial<Shell> = {}): Shell => ({
  logout: () => {},
  instanceAdmin: () => true,
  userId: () => 'u1',
  username: () => 'root-admin',
  desktop: () => false,
  ...over,
});

async function ctx(s: Shell = shell()) {
  const api = new Api(() => {});
  await api.session();
  return new Map<symbol, unknown>([...apiContext(api), ...shellContext(s)]);
}

const session = { 'GET /api/session': { status: 200, body: admin } };
const ws = (id: string, name: string) => ({ id, name, color: '' });
const workspaces = (...w: unknown[]): Reply => ({ status: 200, body: { workspaces: w } });
const member = (id: string, name: string) => ({ id, name, color: '', role: 'admin' });
const notRequired = { 'GET /api/admin/workspaces/w1/require-totp': { status: 200, body: { required: false } } };

const nav = vi.hoisted(() => ({ replaceState: vi.fn() }));
vi.mock('$app/navigation', () => nav);

afterEach(() => {
  history.replaceState(null, '', '/');
  nav.replaceState.mockClear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

async function createNamed(name: string) {
  await fireEvent.input(await screen.findByLabelText('New workspace name'), { target: { value: name } });
  await fireEvent.click(screen.getByRole('button', { name: 'Create workspace' }));
}

describe('workspaces', () => {
  it('creates a workspace, joins it as admin and tells the shell', async () => {
    const changed = vi.fn();
    const server = fakeServer({
      ...session,
      ...notRequired,
      'GET /api/admin/workspaces': [workspaces(), workspaces(ws('w1', 'Lab'))],
      'GET /api/workspaces': [workspaces(), workspaces(member('w1', 'Lab'))],
      'POST /api/admin/workspaces': { status: 201, body: ws('w1', 'Lab') },
      'PUT /api/admin/workspaces/w1/members/root-admin': { status: 204 },
    });
    render(Workspaces, { context: await ctx(shell({ membershipChanged: changed })) });
    await createNamed(' Lab ');
    expect(await screen.findByText('Lab was created, and you are its admin.')).toBeInTheDocument();
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([
      'POST /api/admin/workspaces',
      'PUT /api/admin/workspaces/w1/members/root-admin',
    ]);
    expect(server.bodyOf('POST', '/api/admin/workspaces')).toEqual({ name: 'Lab' });
    expect(server.bodyOf('PUT', '/api/admin/workspaces/w1/members/root-admin')).toEqual({ role: 'admin' });
    expect(changed).toHaveBeenCalledOnce();
    expect(await screen.findByText('You are a member')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Join Lab as admin' })).not.toBeInTheDocument();
  });

  it('creates a workspace on the desktop without the membership routes', async () => {
    const changed = vi.fn();
    const server = fakeServer({
      ...session,
      'GET /api/admin/workspaces': [workspaces(ws('w1', 'Local')), workspaces(ws('w1', 'Local'), ws('w2', 'Lab'))],
      'POST /api/admin/workspaces': { status: 201, body: ws('w2', 'Lab') },
    });
    render(Workspaces, { context: await ctx(shell({ desktop: () => true, membershipChanged: changed })) });
    await createNamed('Lab');
    expect(await screen.findByText('Lab was created.')).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Rename Lab' })).toBeInTheDocument();
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual(['POST /api/admin/workspaces']);
    expect(server.calls.some((c) => c.path === '/api/workspaces')).toBe(false);
    expect(changed).toHaveBeenCalledOnce();
  });

  it('keeps the Join button when the join fails after the create', async () => {
    fakeServer({
      ...session,
      ...notRequired,
      'GET /api/admin/workspaces': [workspaces(), workspaces(ws('w1', 'Lab'))],
      'GET /api/workspaces': workspaces(),
      'POST /api/admin/workspaces': { status: 201, body: ws('w1', 'Lab') },
      'PUT /api/admin/workspaces/w1/members/root-admin': { status: 500, body: { error: 'Something went wrong.' } },
    });
    render(Workspaces, { context: await ctx() });
    await createNamed('Lab');
    expect(await screen.findByRole('alert')).toHaveTextContent('Lab was created, but you could not join it. Something went wrong.');
    expect(await screen.findByRole('button', { name: 'Join Lab as admin' })).toBeEnabled();
  });

  it('shows membership and joins a workspace the admin is not in', async () => {
    const changed = vi.fn();
    const server = fakeServer({
      ...session,
      ...notRequired,
      'GET /api/admin/workspaces': workspaces(ws('w1', 'Lab')),
      'GET /api/workspaces': [workspaces(), workspaces(member('w1', 'Lab'))],
      'PUT /api/admin/workspaces/w1/members/root-admin': { status: 204 },
    });
    render(Workspaces, { context: await ctx(shell({ membershipChanged: changed })) });
    expect(await screen.findByText('You are not a member')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Join Lab as admin' }));
    expect(await screen.findByText('You are now an admin of Lab.')).toBeInTheDocument();
    expect(server.writes()).toHaveLength(1);
    expect(changed).toHaveBeenCalledOnce();
  });

  it('shows the server refusal of a taken name and does not join', async () => {
    const server = fakeServer({
      ...session,
      'GET /api/admin/workspaces': workspaces(),
      'GET /api/workspaces': workspaces(),
      'POST /api/admin/workspaces': { status: 409, body: { error: 'That name is already in use here.' } },
    });
    render(Workspaces, { context: await ctx() });
    await createNamed('Lab');
    expect(await screen.findByRole('alert')).toHaveTextContent('That name is already in use here.');
    expect(server.writes()).toHaveLength(1);
  });
});

describe('rename and delete', () => {
  const contents = (blocking: unknown[], lost: unknown[]): Reply => ({ status: 200, body: { blocking, lost } });
  const two = {
    ...session,
    ...notRequired,
    'GET /api/admin/workspaces/w2/require-totp': { status: 200, body: { required: false } },
    'GET /api/admin/workspaces': workspaces(ws('w1', 'Lab'), ws('w2', 'Prod')),
    'GET /api/workspaces': workspaces(member('w1', 'Lab')),
  };
  const path = '/api/admin/workspaces/w1';

  async function openDialog(button: string, title: string) {
    await fireEvent.click(await screen.findByRole('button', { name: button }));
    return screen.findByRole('dialog', { name: title });
  }

  it('renames a workspace and tells the shell', async () => {
    const changed = vi.fn();
    const server = fakeServer({ ...two, [`PATCH ${path}`]: { status: 200, body: ws('w1', 'Test') } });
    render(Workspaces, { context: await ctx(shell({ membershipChanged: changed })) });
    const dialog = await openDialog('Rename Lab', 'Rename Lab');
    const field = within(dialog).getByLabelText('Workspace name');
    expect(field).toHaveValue('Lab');
    expect(within(dialog).getByRole('button', { name: 'Rename' })).toBeDisabled();
    await fireEvent.input(field, { target: { value: ' Test ' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Rename' }));
    expect(await screen.findByText('Lab was renamed to Test.')).toBeInTheDocument();
    expect(server.bodyOf('PATCH', path)).toEqual({ name: 'Test' });
    expect(changed).toHaveBeenCalledOnce();
  });

  it('shows why a name was refused', async () => {
    fakeServer({ ...two, [`PATCH ${path}`]: { status: 409, body: { error: 'That name is already in use here.' } } });
    render(Workspaces, { context: await ctx() });
    const dialog = await openDialog('Rename Lab', 'Rename Lab');
    await fireEvent.input(within(dialog).getByLabelText('Workspace name'), { target: { value: 'Prod' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Rename' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('That name is already in use here.');
  });

  it('offers no delete while something must be moved first', async () => {
    const server = fakeServer({
      ...two,
      [`GET ${path}/contents`]: contents(
        [
          { kind: 'hosts', count: 3 },
          { kind: 'credentials', count: 1 },
        ],
        [{ kind: 'members', count: 1 }],
      ),
    });
    render(Workspaces, { context: await ctx() });
    const dialog = await openDialog('Delete Lab', 'Delete Lab?');
    const list = await within(dialog).findByRole('list', { name: 'Move or remove first' });
    expect(within(list).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['3 hosts', '1 credential profile']);
    expect(within(dialog).queryByRole('button', { name: 'Delete workspace' })).not.toBeInTheDocument();
    expect(server.writes()).toEqual([]);
  });

  it('deletes only after the exact name, and leaves ?w=', async () => {
    history.replaceState(null, '', '/admin?w=w1');
    const changed = vi.fn();
    const server = fakeServer({
      ...two,
      [`GET ${path}/contents`]: contents(
        [],
        [
          { kind: 'members', count: 2 },
          { kind: 'runbooks', count: 1 },
        ],
      ),
      [`DELETE ${path}`]: { status: 204 },
    });
    render(Workspaces, { context: await ctx(shell({ membershipChanged: changed })) });
    const dialog = await openDialog('Delete Lab', 'Delete Lab?');
    const list = await within(dialog).findByRole('list', { name: 'Removed with the workspace' });
    expect(list).toHaveTextContent('2 members (lose access)');
    expect(list).toHaveTextContent('1 runbook');
    expect(dialog).toHaveTextContent('cannot be undone. The audit log keeps its entries.');
    expect(dialog).not.toHaveTextContent('only workspace');
    const button = within(dialog).getByRole('button', { name: 'Delete workspace' });
    const field = within(dialog).getByLabelText('Type Lab to confirm');
    await fireEvent.input(field, { target: { value: 'lab' } });
    expect(button).toBeDisabled();
    await fireEvent.input(field, { target: { value: 'Lab' } });
    await fireEvent.click(button);
    expect(await screen.findByText('Lab was deleted.')).toBeInTheDocument();
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([`DELETE ${path}`]);
    // The server checks what the admin saw and typed.
    expect(server.bodyOf('DELETE', path)).toEqual({ name: 'Lab', lost: [{ kind: 'members', count: 2 }, { kind: 'runbooks', count: 1 }] });
    expect(nav.replaceState).toHaveBeenCalledWith(expect.objectContaining({ pathname: '/admin', search: '' }), {});
    expect(changed).toHaveBeenCalledOnce();
    await waitFor(() => expect(screen.getByRole('heading', { name: 'Workspaces' })).toHaveFocus());
  });

  it('reads the contents again when the server refuses', async () => {
    fakeServer({
      ...two,
      [`GET ${path}/contents`]: [contents([], []), contents([{ kind: 'hosts', count: 1 }], [])],
      [`DELETE ${path}`]: { status: 409, body: { error: 'Only empty folders and workspaces can be deleted.' } },
    });
    render(Workspaces, { context: await ctx() });
    const dialog = await openDialog('Delete Lab', 'Delete Lab?');
    await fireEvent.input(await within(dialog).findByLabelText('Type Lab to confirm'), { target: { value: 'Lab' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Delete workspace' }));
    expect(await within(dialog).findByRole('list', { name: 'Move or remove first' })).toHaveTextContent('1 host');
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Only empty folders and workspaces can be deleted.');
  });

  it('warns about the last workspace on the desktop and names no members', async () => {
    fakeServer({
      ...session,
      'GET /api/admin/workspaces': workspaces(ws('w1', 'Local')),
      [`GET ${path}/contents`]: contents([], [{ kind: 'members', count: 1 }]),
    });
    render(Workspaces, { context: await ctx(shell({ desktop: () => true })) });
    const dialog = await openDialog('Delete Local', 'Delete Local?');
    await within(dialog).findByLabelText('Type Local to confirm');
    expect(dialog).toHaveTextContent('This is your only workspace.');
    expect(dialog).not.toHaveTextContent('member');
  });
});

describe('admin page sections', () => {
  it('shows a non-admin nothing and calls no admin route', async () => {
    const server = fakeServer({ 'GET /api/session': { status: 200, body: operator } });
    render(Admin, { context: await ctx(shell({ instanceAdmin: () => false })) });
    expect(screen.queryByRole('heading', { name: 'Workspaces' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Add user' })).not.toBeInTheDocument();
    expect(server.calls.some((c) => c.path.startsWith('/api/admin/'))).toBe(false);
  });

  it('has workspaces but no user sections on desktop', async () => {
    const server = fakeServer({
      ...session,
      'GET /api/desktop': { status: 200, body: { setupRequired: false, keychainAvailable: false, keychainEnabled: false, vault: 'unsealed' } },
      'GET /api/admin/backups': { status: 200, body: { backups: [] } },
      'GET /api/update': { status: 404 },
      'GET /api/admin/workspaces': workspaces(ws('w1', 'Local')),
    });
    render(Admin, { context: await ctx(shell({ desktop: () => true })) });
    await screen.findByRole('heading', { name: 'Backups' });
    expect(await screen.findByRole('button', { name: 'Rename Local' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Delete Local' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create workspace' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Users and sign-in' })).not.toBeInTheDocument();
    expect(server.calls.some((c) => c.path === '/api/admin/users' || c.path === '/api/workspaces' || c.path.includes('require-totp'))).toBe(false);
  });
});

const user = (id: string, username: string, over: object = {}) => ({
  id,
  username,
  instanceAdmin: false,
  passwordChangeRequired: false,
  disabled: false,
  hasPassword: true,
  identity: null,
  totpEnabled: false,
  ...over,
});
const root = user('u1', 'root-admin', { instanceAdmin: true });
const bob = user('u2', 'bob');
const usersRoutes = (...users: unknown[]) => ({
  ...session,
  'GET /api/admin/users': { status: 200, body: { users } },
  'GET /api/auth/oidc/providers': { status: 200, body: { providers: [] } },
  'GET /api/admin/password-login': { status: 200, body: { mode: 'all' } },
});

describe('users', () => {
  it('adds a user and shows the one-time password once', async () => {
    const writeText = vi.fn(async () => {});
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
    const server = fakeServer({
      ...usersRoutes(root),
      'POST /api/admin/users': { status: 201, body: { user: user('u3', 'carol'), password: 'otp-secret-1' } },
    });
    render(Users, { context: await ctx() });
    await screen.findByRole('table');
    await fireEvent.input(screen.getByLabelText('New username'), { target: { value: 'carol' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Add user' }));
    const dialog = await screen.findByRole('dialog', { name: 'One-time password for carol' });
    expect(within(dialog).getByText('otp-secret-1')).toBeInTheDocument();
    expect(server.bodyOf('POST', '/api/admin/users')).toEqual({ username: 'carol' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Copy password' }));
    expect(writeText).toHaveBeenCalledWith('otp-secret-1');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Done' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain('otp-secret-1');
    expect(JSON.stringify([localStorage, sessionStorage])).not.toContain('otp-secret-1');
  });

  it('resets a password only after confirmation, and offers no self reset or last-admin demotion', async () => {
    const server = fakeServer({
      ...usersRoutes(root, bob, user('u4', 'sso', { hasPassword: false, identity: { provider: 'corp', subject: 's' } })),
      'POST /api/admin/users/u2/reset-password': { status: 200, body: { user: bob, password: 'otp-secret-2' } },
    });
    render(Users, { context: await ctx() });
    await screen.findByRole('table');
    expect(screen.queryByRole('button', { name: 'Reset password of root-admin' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Reset password of sso' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Remove instance admin from root-admin' })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Reset password of bob' }));
    expect(server.writes()).toHaveLength(0);
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Reset password' }));
    const dialog = await screen.findByRole('dialog', { name: 'One-time password for bob' });
    expect(within(dialog).getByText('otp-secret-2')).toBeInTheDocument();
    await fireEvent.keyDown(dialog, { key: 'Escape' });
    expect(document.body.textContent).not.toContain('otp-secret-2');
  });

  it('grants and removes instance admin after confirmation and shows a refusal', async () => {
    const server = fakeServer({
      ...usersRoutes(root, bob, user('u5', 'dan', { instanceAdmin: true })),
      'PUT /api/admin/users/u2/instance-admin': { status: 204 },
      'PUT /api/admin/users/u5/instance-admin': { status: 409, body: { error: 'The last enabled instance admin cannot be demoted or disabled.' } },
    });
    render(Users, { context: await ctx() });
    await screen.findByRole('table');
    await fireEvent.click(screen.getByRole('button', { name: 'Make bob instance admin' }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Make instance admin' }));
    await waitFor(() => expect(server.bodyOf('PUT', '/api/admin/users/u2/instance-admin')).toEqual({ instanceAdmin: true }));
    await screen.findByText('bob is an instance admin.');
    await fireEvent.click(screen.getByRole('button', { name: 'Remove instance admin from dan' }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Remove instance admin' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The last enabled instance admin');
    expect(server.bodyOf('PUT', '/api/admin/users/u5/instance-admin')).toEqual({ instanceAdmin: false });
  });
});

describe('no workspace', () => {
  it('sends a server instance admin to Administration', async () => {
    render(NoWorkspace, { context: new Map(shellContext(shell())), props: { ask: true } });
    expect(screen.getByRole('link', { name: 'Administration' })).toHaveAttribute('href', '/admin');
    expect(screen.queryByText(/Ask an instance admin/)).not.toBeInTheDocument();
  });

  it('sends the desktop user to Administration too', () => {
    render(NoWorkspace, { context: new Map(shellContext(shell({ desktop: () => true }))), props: { ask: true } });
    expect(screen.getByRole('link', { name: 'Administration' })).toHaveAttribute('href', '/admin');
    expect(screen.getByText(/start it again/)).toBeInTheDocument();
  });

  it.each([
    ['others', shell({ instanceAdmin: () => false }), /Ask an instance admin/],
    ['the desktop app for a non-admin', shell({ desktop: () => true, instanceAdmin: () => false }), /start it again/],
  ])('has no link for %s', (_, s, says) => {
    render(NoWorkspace, { context: new Map(shellContext(s)), props: { ask: true } });
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
    expect(screen.getByText(says)).toBeInTheDocument();
  });
});
