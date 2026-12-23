import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer } from '../fake-server.test-util';
import { shellContext } from '../shell';
import Users from '../admin/Users.svelte';
import Account from './Account.svelte';
import LoginForm from './LoginForm.svelte';

async function ctx() {
  const api = new Api(() => {});
  await api.session();
  return new Map<symbol, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => true })]);
}

const session = {
  'GET /api/session': { status: 200, body: admin },
  'GET /api/totp': { status: 200, body: { enabled: false, available: true, recoveryCodesLeft: 0, requiredBy: [] } },
};
const providers = { 'GET /api/auth/oidc/providers': { status: 200, body: { providers: [{ id: 'corp', name: 'Corp SSO' }, { id: '../x', name: 'Bad' }] } } };

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  history.replaceState(null, '', '/');
});

describe('login buttons', () => {
  it('shows a plain link per valid provider and drops an unsafe id', async () => {
    fakeServer({ ...session, ...providers });
    render(LoginForm, { context: await ctx(), props: { onLogin: () => {} } });
    const link = await screen.findByRole('link', { name: 'Sign in with Corp SSO' });
    expect(link).toHaveAttribute('href', '/auth/oidc/corp/start');
    expect(screen.queryByRole('link', { name: /Bad/ })).not.toBeInTheDocument();
  });

  it('shows no buttons when the provider list cannot be read', async () => {
    fakeServer({ ...session, 'GET /api/auth/oidc/providers': { status: 500, body: { error: 'x' } } });
    render(LoginForm, { context: await ctx(), props: { onLogin: () => {} } });
    await screen.findByRole('button', { name: 'Sign in' });
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
  });
});

describe('account: linked sign-in', () => {
  it('re-asks the password, sends it once, and clears the field', async () => {
    const assign = vi.fn();
    vi.stubGlobal('location', { ...window.location, href: 'https://l.example/account', assign });
    const server = fakeServer({ ...session, ...providers, 'POST /api/auth/oidc/corp/link': { status: 200, body: { url: 'https://idp.example/auth?x=1' } } });
    render(Account, { context: await ctx() });
    await screen.findByLabelText('Provider');
    await fireEvent.input(screen.getByLabelText('Your Lumarack password'), { target: { value: 'hunter2hunter2' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Link to provider' }));
    await waitFor(() => expect(assign).toHaveBeenCalledWith('https://idp.example/auth?x=1'));
    expect(server.bodyOf('POST', '/api/auth/oidc/corp/link')).toEqual({ password: 'hunter2hunter2' });
    expect(screen.getByLabelText<HTMLInputElement>('Your Lumarack password').value).toBe('');
  });

  it('refuses a non-https provider address', async () => {
    const assign = vi.fn();
    vi.stubGlobal('location', { ...window.location, href: 'https://l.example/account', assign });
    fakeServer({ ...session, ...providers, 'POST /api/auth/oidc/corp/link': { status: 200, body: { url: 'javascript:alert(1)' } } });
    render(Account, { context: await ctx() });
    await screen.findByLabelText('Provider');
    await fireEvent.input(screen.getByLabelText('Your Lumarack password'), { target: { value: 'x'.repeat(12) } });
    await fireEvent.click(screen.getByRole('button', { name: 'Link to provider' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('cannot be used');
    expect(assign).not.toHaveBeenCalled();
  });

  it('shows a wrong password', async () => {
    fakeServer({ ...session, ...providers, 'POST /api/auth/oidc/corp/link': { status: 403, body: { error: 'The password is wrong.' } } });
    render(Account, { context: await ctx() });
    await screen.findByLabelText('Provider');
    await fireEvent.input(screen.getByLabelText('Your Lumarack password'), { target: { value: 'nope' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Link to provider' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The password is wrong.');
  });

  it('on return shows the verified identity and links only after confirmation', async () => {
    vi.stubGlobal('location', { ...window.location, href: 'https://l.example/account?oidc=link' });
    const server = fakeServer({
      ...session,
      ...providers,
      'GET /api/auth/oidc/link/pending': { status: 200, body: { provider: 'corp', providerName: 'Corp SSO', subject: 'sub-<b>1</b>', name: 'Ada' } },
      'POST /api/auth/oidc/link/confirm': { status: 204 },
    });
    render(Account, { context: await ctx() });
    expect(await screen.findByText('sub-<b>1</b>')).toBeInTheDocument();
    expect(server.writes()).toHaveLength(0);
    await fireEvent.click(screen.getByRole('button', { name: 'Link this identity' }));
    expect(await screen.findByRole('status')).toHaveTextContent('now linked to Corp SSO');
    expect(server.writes().map((c) => c.path)).toEqual(['/api/auth/oidc/link/confirm']);
  });

  it('says so when nothing is pending, and shows an already-linked refusal', async () => {
    vi.stubGlobal('location', { ...window.location, href: 'https://l.example/account?oidc=link' });
    fakeServer({ ...session, ...providers, 'GET /api/auth/oidc/link/pending': { status: 404, body: { error: 'none' } } });
    render(Account, { context: await ctx() });
    expect(await screen.findByRole('alert')).toHaveTextContent('Start again');
  });

  it('surfaces a refused confirmation', async () => {
    vi.stubGlobal('location', { ...window.location, href: 'https://l.example/account?oidc=link' });
    fakeServer({
      ...session,
      ...providers,
      'GET /api/auth/oidc/link/pending': { status: 200, body: { provider: 'corp', providerName: 'Corp SSO', subject: 's', name: '' } },
      'POST /api/auth/oidc/link/confirm': { status: 409, body: { error: 'That identity is linked to another user.' } },
    });
    render(Account, { context: await ctx() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Link this identity' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('linked to another user');
  });
});

const user = (o: object) => ({ id: 'u2', username: 'ada', instanceAdmin: false, passwordChangeRequired: false, disabled: false, hasPassword: true, identity: null, ...o });

describe('directory sign-in', () => {
  const routes = {
    'GET /api/auth/oidc/providers': { status: 200, body: { providers: [] } },
    'GET /api/auth/directory': { status: 200, body: { enabled: true, name: 'Corp AD' } },
  };

  it('sends a password only to the account that was chosen', async () => {
    const server = fakeServer({
      ...routes,
      'POST /api/login/directory': { status: 401, body: { error: 'The username or password is wrong.' } },
      'POST /api/login': { status: 401, body: { error: 'The username or password is wrong.' } },
    });
    render(LoginForm, { props: { onLogin: () => {} }, context: new Map([...apiContext(new Api(() => {}))]) });
    const account = await screen.findByLabelText('Account');
    expect(account).toHaveValue('directory');
    await fireEvent.input(screen.getByLabelText('Username'), { target: { value: 'ada' } });
    await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'pw' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await screen.findByRole('alert');
    expect(server.writes().map((c) => c.path)).toEqual(['/api/login/directory']);
    expect(screen.getByLabelText('Password')).toHaveValue('');
    await fireEvent.change(account, { target: { value: 'local' } });
    await fireEvent.input(screen.getByLabelText('Password'), { target: { value: 'pw' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(server.writes().map((c) => c.path)).toEqual(['/api/login/directory', '/api/login']));
  });

  it('links the own account with both passwords', async () => {
    const server = fakeServer({ ...session, ...routes, 'POST /api/auth/directory/link': { status: 204 } });
    render(Account, { context: await ctx() });
    await fireEvent.input(await screen.findByLabelText('Your Lumarack password'), { target: { value: 'mine' } });
    await fireEvent.input(screen.getByLabelText('Username in the directory'), { target: { value: 'ada' } });
    await fireEvent.input(screen.getByLabelText('Password in the directory'), { target: { value: 'theirs' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Link account' }));
    await screen.findByText(/now linked to Corp AD/);
    expect(server.bodyOf('POST', '/api/auth/directory/link')).toEqual({ password: 'mine', username: 'ada', directoryPassword: 'theirs' });
  });
});

describe('admin users', () => {
  const base = (users: object[]) => ({
    ...session,
    ...providers,
    'GET /api/admin/users': { status: 200, body: { users } },
    'GET /api/admin/password-login': { status: 200, body: { mode: 'all' } },
  });

  it('shows the identity of linked users and marks SSO-only', async () => {
    fakeServer(base([user({}), user({ id: 'u3', username: 'bob', hasPassword: false, identity: { provider: 'corp', issuer: 'https://i', subject: 'abc-123' } })]));
    render(Users, { context: await ctx() });
    expect(await screen.findByText('abc-123')).toBeInTheDocument();
    expect(screen.getByText(/Corp SSO:/)).toHaveTextContent('no Lumarack password');
  });

  it('disables a user, unlinks, links and sets the policy', async () => {
    const server = fakeServer({
      ...base([user({}), user({ id: 'u3', username: 'bob', identity: { provider: 'corp', issuer: 'i', subject: 's' } })]),
      'PUT /api/admin/users/u2/disabled': { status: 204 },
      'DELETE /api/admin/users/u3/identity': { status: 204 },
      'PUT /api/admin/users/u2/identity': { status: 204 },
      'PUT /api/admin/password-login': { status: 200, body: { mode: 'admins_only' } },
    });
    render(Users, { context: await ctx() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Disable ada' }));
    await waitFor(() => expect(server.bodyOf('PUT', '/api/admin/users/u2/disabled')).toEqual({ disabled: true }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Unlink bob' }));
    await waitFor(() => expect(server.writes().some((c) => c.method === 'DELETE')).toBe(true));
    await fireEvent.click(await screen.findByRole('button', { name: 'Link ada' }));
    await fireEvent.input(screen.getByLabelText(/Subject/), { target: { value: 'sub-9' } });
    await fireEvent.click(screen.getByLabelText(/Remove the Lumarack password/));
    await fireEvent.click(screen.getByRole('button', { name: 'Save link' }));
    await waitFor(() => expect(server.bodyOf('PUT', '/api/admin/users/u2/identity')).toEqual({ provider: 'corp', subject: 'sub-9', ssoOnly: true }));
    await fireEvent.change(screen.getByLabelText('Password sign-in'), { target: { value: 'admins_only' } });
    await waitFor(() => expect(server.bodyOf('PUT', '/api/admin/password-login')).toEqual({ mode: 'admins_only' }));
  });

  it('links a directory account by the ID a lookup found, never by the typed name', async () => {
    const server = fakeServer({
      ...base([user({})]),
      'GET /api/auth/directory': { status: 200, body: { enabled: true, name: 'Corp AD' } },
      'POST /api/admin/directory/find-user': { status: 200, body: { user: { id: '9f0c', login: 'ada', name: 'Ada L', dn: 'cn=Ada,dc=x', off: '' } } },
      'PUT /api/admin/users/u2/identity': { status: 204 },
    });
    render(Users, { context: await ctx() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Link ada' }));
    expect(screen.getByRole('button', { name: 'Save link' })).toBeDisabled();
    await fireEvent.click(screen.getByRole('button', { name: 'Find' }));
    await screen.findByText('cn=Ada,dc=x');
    await fireEvent.click(screen.getByRole('button', { name: 'Save link' }));
    await waitFor(() => expect(server.bodyOf('PUT', '/api/admin/users/u2/identity')).toEqual({ provider: 'directory', subject: '9f0c', ssoOnly: false }));
  });

  it('shows a refusal such as the last admin', async () => {
    fakeServer({ ...base([user({ id: 'u1', username: 'root', instanceAdmin: true })]), 'PUT /api/admin/users/u1/disabled': { status: 409, body: { error: 'The last instance admin cannot be removed.' } } });
    render(Users, { context: await ctx() });
    await fireEvent.click(await screen.findByRole('button', { name: 'Disable root' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('last instance admin');
  });
});
