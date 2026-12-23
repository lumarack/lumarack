import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, type Reply } from '../fake-server.test-util';
import Directory from './Directory.svelte';
import GroupRoles from './GroupRoles.svelte';

const path = '/api/admin/directory';
const empty = {
  enabled: false, name: '', kind: '', servers: null, tls: '', ca: '', bind: '', bindDn: '', upnSuffix: '', baseDn: '', userFilter: '',
  loginAttr: '', groupBase: '', provision: false, maxFailures: 0, configured: false, hasSecret: false, check: null,
};
const stored = {
  ...empty, enabled: true, name: 'Corp', kind: 'ad', servers: ['dc1.example.com:636'], tls: 'ldaps', bind: 'service',
  bindDn: 'svc@example.com', baseDn: 'dc=example,dc=com', maxFailures: 3, configured: true, hasSecret: true,
};

async function start(component: typeof Directory | typeof GroupRoles, routes: Record<string, Reply | Reply[]>) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: admin }, ...routes });
  const api = new Api(() => {});
  await api.session();
  render(component as typeof Directory, { context: new Map([...apiContext(api)]) });
  return server;
}

afterEach(() => vi.unstubAllGlobals());

describe('directory settings', () => {
  it('sets a directory up, and sends the password once', async () => {
    const server = await start(Directory, { [`GET ${path}`]: { status: 200, body: empty }, [`PUT ${path}`]: { status: 200, body: stored } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Set up a directory…' }));
    await fireEvent.input(screen.getByLabelText('Servers'), { target: { value: 'dc1.example.com:636\n dc2.example.com:636 ' } });
    await fireEvent.input(screen.getByLabelText('Service account'), { target: { value: 'svc@example.com' } });
    await fireEvent.input(screen.getByLabelText('Service account password'), { target: { value: 'very secret' } });
    await fireEvent.input(screen.getByLabelText('Where users are (base DN)'), { target: { value: 'dc=example,dc=com' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save directory' }));
    await screen.findByText(/Users can sign in with the directory/);
    expect(server.bodyOf('PUT', path)).toMatchObject({
      enabled: true, kind: 'ad', tls: 'ldaps', bind: 'service', provision: false, maxFailures: 3, bindPassword: 'very secret',
      servers: ['dc1.example.com:636', 'dc2.example.com:636'],
    });
    expect(screen.getByLabelText('Service account password')).toHaveValue('');
    expect(screen.queryByText(/OpenLDAP or/)?.tagName).toBe('OPTION');
  });

  it('asks for the password again when it would go elsewhere', async () => {
    await start(Directory, { [`GET ${path}`]: { status: 200, body: stored } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Change directory…' }));
    expect(screen.getByLabelText('Service account password')).not.toBeRequired();
    await fireEvent.input(screen.getByLabelText('Servers'), { target: { value: 'other.example.com:636' } });
    expect(screen.getByLabelText('Service account password')).toBeRequired();
    expect(screen.getByText(/Enter it again/)).toBeInTheDocument();
  });

  it('shows each step of a test in words and drops the user’s password', async () => {
    const server = await start(Directory, {
      [`GET ${path}`]: { status: 200, body: stored },
      [`POST ${path}/test`]: {
        status: 200,
        body: { steps: [{ name: 'connect', server: 'dc1.example.com:636', problem: '' }, { name: 'account', problem: 'account_refused' }], user: null, groupCount: 0, roles: [] },
      },
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Change directory…' }));
    await fireEvent.input(screen.getByLabelText('User to look up'), { target: { value: 'ada' } });
    await fireEvent.input(screen.getByLabelText('Their password'), { target: { value: 'pw' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Test' }));
    await screen.findByText(/The directory refused the service account\. Check/);
    expect(server.bodyOf('POST', `${path}/test`)).toMatchObject({ testUser: 'ada', testPassword: 'pw', bindPassword: '' });
    expect(screen.getByLabelText('Their password')).toHaveValue('');
  });

  it('drops a test’s answer when the settings change, and the typed passwords on Cancel', async () => {
    await start(Directory, {
      [`GET ${path}`]: { status: 200, body: stored },
      [`POST ${path}/test`]: { status: 200, body: { steps: [{ name: 'connect', problem: '' }], user: null, groupCount: 0, roles: [] } },
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Change directory…' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Test' }));
    expect(await screen.findByText('OK')).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText('Servers'), { target: { value: 'other.example.com:636' } });
    expect(screen.queryByText('OK')).toBeNull();
    await fireEvent.input(screen.getByLabelText('User to look up'), { target: { value: 'ada' } });
    await fireEvent.input(screen.getByLabelText('Their password'), { target: { value: 'pw' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Change directory…' }));
    expect(screen.getByLabelText('Their password')).toHaveValue('');
    expect(screen.getByLabelText('User to look up')).toHaveValue('');
  });

  it('says that the last check failed', async () => {
    await start(Directory, { [`GET ${path}`]: { status: 200, body: { ...stored, check: { at: new Date().toISOString(), users: 0, problem: 'no_connection' } } } });
    expect(await screen.findByRole('alert')).toHaveTextContent('signed out after half an hour');
  });
});

describe('roles for groups', () => {
  const list = '/api/admin/group-mappings';
  const mapping = {
    id: 'm1', provider: 'directory', groupKey: 'S-1-5-21-1', groupName: 'Ops', workspaceId: 'w1', workspace: 'Client A', folderId: '',
    folder: '', role: 'operator', fleet: true, holders: 2,
  };
  const routes = {
    [`GET ${list}`]: { status: 200, body: { mappings: [mapping], providers: [{ id: 'directory', name: 'Corp' }, { id: 'kc', name: 'Keycloak' }] } },
    'GET /api/admin/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A' }] } },
    'GET /api/workspaces/w1/folders': { status: 200, body: { folders: [] } },
    'POST /api/admin/directory/find-groups': { status: 200, body: { groups: [{ key: 'S-1-5-21-9', name: 'Admins', dn: 'cn=Admins,dc=x' }] } },
    [`POST ${list}`]: { status: 201, body: mapping },
    [`DELETE ${list}/m1`]: { status: 204 },
  };

  it('makes a group instance admins only after a confirmation', async () => {
    const server = await start(GroupRoles, routes);
    await fireEvent.input(await screen.findByLabelText('Part of the group’s name'), { target: { value: 'adm' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Find groups' }));
    await screen.findByRole('option', { name: 'Admins (cn=Admins,dc=x)' });
    await fireEvent.change(screen.getByLabelText('Role'), { target: { value: 'instance_admin' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Give role' }));
    const dialog = await screen.findByRole('dialog');
    expect(server.bodyOf('POST', list)).toBeUndefined();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Make instance admins' }));
    await waitFor(() =>
      expect(server.bodyOf('POST', list)).toEqual({
        provider: 'directory', groupKey: 'S-1-5-21-9', groupName: 'Admins', workspaceId: '', folderId: '', role: 'instance_admin', fleet: false,
        confirmInstanceAdmin: true,
      }),
    );
  });

  it('takes a provider’s group as typed, and removes a role', async () => {
    const server = await start(GroupRoles, routes);
    await fireEvent.change(await screen.findByLabelText('Groups from'), { target: { value: 'kc' } });
    await fireEvent.input(screen.getByLabelText('Group, exactly as the provider sends it'), { target: { value: '/ops' } });
    await fireEvent.change(screen.getByLabelText('Workspace'), { target: { value: 'w1' } });
    // Not before the folders are read: the whole workspace is a choice, never a default for want of them.
    expect(screen.getByRole('button', { name: 'Give role' })).toBeDisabled();
    await waitFor(() => expect(screen.getByLabelText('Folder')).toHaveDisplayValue('The whole workspace'));
    await fireEvent.click(screen.getByRole('button', { name: 'Give role' }));
    await waitFor(() => expect(server.bodyOf('POST', list)).toMatchObject({ provider: 'kc', groupKey: '/ops', workspaceId: 'w1', role: 'viewer', confirmInstanceAdmin: false }));
    expect(await screen.findByText(/^\/ops is now Viewer in Client A\./)).toBeInTheDocument();
    await fireEvent.click(await screen.findByRole('button', { name: 'Remove the role of Ops (Client A)' }));
    expect(screen.getByText(/2 users lose/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Remove role' }));
    await waitFor(() => expect(server.calls.some((c) => c.method === 'DELETE')).toBe(true));
  });
});
