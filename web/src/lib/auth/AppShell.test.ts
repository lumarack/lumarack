import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { admin, fakeServer, operator, resetAdmin, type Reply } from '../fake-server.test-util';
import { chooseItem, itemNames, openMenu } from '../menu.test-util';
import AppShell from './AppShell.svelte';

const children = createRawSnippet(() => ({ render: () => '<p>Workspace content</p>' }));

const setupDone: Reply = { status: 404 };
const noSession: Reply = { status: 401, body: { error: 'Sign in to continue.' } };
const unsealed: Reply = { status: 200, body: { state: 'unsealed' } };
const sealed: Reply = { status: 200, body: { state: 'sealed' } };
const secrets = ['Setup token', 'Admin password', 'Repeat the admin password', 'Vault passphrase', 'Repeat the vault passphrase'];

function start() {
  return render(AppShell, { children });
}

function type(label: string | RegExp, value: string) {
  return fireEvent.input(screen.getByLabelText(label), { target: { value } });
}

function valueOf(label: string | RegExp) {
  return screen.getByLabelText<HTMLInputElement>(label).value;
}

function expectJSONWrites(writes: { init: RequestInit }[]) {
  expect(writes.length).toBeGreaterThan(0);
  for (const w of writes) {
    expect(new Headers(w.init.headers).get('Content-Type')).toBe('application/json');
  }
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('start routing', () => {
  it('shows setup when setup is required', async () => {
    fakeServer({ 'GET /api/setup': { status: 200, body: { setupRequired: true } } });
    start();
    expect(await screen.findByRole('heading', { name: 'Set up Lumarack' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Sign in' })).not.toBeInTheDocument();
    expect(screen.queryByText('Workspace content')).not.toBeInTheDocument();
  });

  it('shows login without a session', async () => {
    fakeServer({ 'GET /api/setup': setupDone, 'GET /api/session': noSession });
    start();
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Log out' })).not.toBeInTheDocument();
  });

  it('shows the workspace and logout with a session', async () => {
    fakeServer({ 'GET /api/setup': setupDone, 'GET /api/session': { status: 200, body: operator }, 'GET /api/vault/status': unsealed });
    start();
    expect(await screen.findByText('Workspace content')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Log out' })).toBeInTheDocument();
    expect(screen.getByText('oper')).toBeInTheDocument();
    await waitFor(() => expect(fetch).toHaveBeenCalledWith('/api/vault/status', expect.anything()));
    expect(screen.queryByText('The vault is sealed')).not.toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('links to the sections, keeping the open workspace', async () => {
    fakeServer({ 'GET /api/setup': setupDone, 'GET /api/session': { status: 200, body: operator }, 'GET /api/vault/status': unsealed });
    history.replaceState(null, '', '/?w=w1&host=h1');
    start();
    const nav = await screen.findByRole('navigation', { name: 'Sections' });
    const link = within(nav).getByRole('link', { name: 'Hosts' });
    await fireEvent.focus(link);
    expect(link).toHaveAttribute('href', '/?w=w1');
    history.replaceState(null, '', '/');
  });

  it('reports a server that cannot answer and retries', async () => {
    fakeServer({
      'GET /api/setup': [{ status: 500, body: { error: 'Something went wrong on the server.' } }, setupDone],
      'GET /api/session': noSession,
    });
    start();
    expect(await screen.findByRole('alert')).toHaveTextContent('Something went wrong on the server.');
    await fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
  });

  it('returns to login on a 401 from the vault status', async () => {
    fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': { status: 200, body: operator },
      'GET /api/vault/status': { status: 401, body: { error: 'Your session has ended.' } },
    });
    start();
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.queryByText('Workspace content')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Log out' })).not.toBeInTheDocument();
  });

  it('says when the vault status cannot be read', async () => {
    fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': { status: 200, body: operator },
      'GET /api/vault/status': { status: 500, body: { error: 'Something went wrong on the server.' } },
    });
    start();
    expect(await screen.findByRole('alert')).toHaveTextContent('The vault status could not be read.');
    expect(screen.getByText('Workspace content')).toBeInTheDocument();
  });
});

describe('session expiry', () => {
  it('returns to login once expiresAt has passed', async () => {
    const soon = { ...operator, expiresAt: new Date(Date.now() + 50).toISOString() };
    const srv = fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': [{ status: 200, body: soon }, noSession],
      'GET /api/vault/status': unsealed,
    });
    start();
    expect(await screen.findByText('Workspace content')).toBeInTheDocument();
    expect(await screen.findByRole('heading', { name: 'Sign in' }, { timeout: 3000 })).toBeInTheDocument();
    expect(srv.calls.filter((c) => c.path === '/api/session')).toHaveLength(2);
  });

  it('sets no timer for an expiresAt in the past, so it never polls in a loop', async () => {
    const past = { ...operator, expiresAt: new Date(Date.now() - 60_000).toISOString() };
    const srv = fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': { status: 200, body: past },
      'GET /api/vault/status': unsealed,
    });
    start();
    expect(await screen.findByText('Workspace content')).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 1500));
    expect(srv.calls.filter((c) => c.path === '/api/session')).toHaveLength(1);
    expect(screen.getByText('Workspace content')).toBeInTheDocument();
  });
});

describe('setup', () => {
  const required: Reply = { status: 200, body: { setupRequired: true } };

  async function fill(passphraseRepeat = 'vault passphrase 1') {
    await type('Setup token', ' tok-123 ');
    await type('Admin username', 'root-admin');
    await type('Admin password', 'admin password 1');
    await type('Repeat the admin password', 'admin password 1');
    await type('Vault passphrase', 'vault passphrase 1');
    await type('Repeat the vault passphrase', passphraseRepeat);
  }

  function submit() {
    return fireEvent.click(screen.getByRole('button', { name: 'Complete setup' }));
  }

  function expectSecretsCleared() {
    for (const label of secrets) expect(valueOf(label)).toBe('');
  }

  it('says where the token is printed and sets autocomplete', async () => {
    fakeServer({ 'GET /api/setup': required });
    start();
    const token = await screen.findByLabelText('Setup token');
    expect(token).toHaveAccessibleDescription(/console/);
    expect(token).toHaveAttribute('autocomplete', 'one-time-code');
    expect(token).toHaveAttribute('spellcheck', 'false');
    expect(screen.getByLabelText('Admin username')).toHaveAttribute('spellcheck', 'false');
    // The vault passphrase is its own autofill section, so password managers
    // do not file it as the admin's login password.
    const autocomplete: Record<string, string> = {
      'Admin password': 'new-password',
      'Repeat the admin password': 'new-password',
      'Vault passphrase': 'section-vault new-password',
      'Repeat the vault passphrase': 'section-vault new-password',
    };
    for (const [label, value] of Object.entries(autocomplete)) {
      expect(screen.getByLabelText(label)).toHaveAttribute('autocomplete', value);
      expect(screen.getByLabelText(label)).toHaveAttribute('type', 'password');
    }
  });

  it('goes to login when setup was completed elsewhere meanwhile', async () => {
    fakeServer({
      'GET /api/setup': [required, setupDone],
      'POST /api/setup': { status: 404 },
      'GET /api/session': noSession,
    });
    start();
    await screen.findByLabelText('Setup token');
    await fill();
    await submit();
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
  });

  it('completes setup and opens the workspace', async () => {
    const srv = fakeServer({
      'GET /api/setup': required,
      'POST /api/setup': { status: 200, body: admin },
      'GET /api/vault/status': unsealed,
    });
    start();
    await screen.findByLabelText('Setup token');
    await fill();
    await submit();
    expect(await screen.findByText('Workspace content')).toBeInTheDocument();
    expect(screen.getByText('root-admin')).toBeInTheDocument();
    expect(srv.bodyOf('POST', '/api/setup')).toEqual({
      token: 'tok-123',
      username: 'root-admin',
      password: 'admin password 1',
      vaultPassphrase: 'vault passphrase 1',
    });
    expect(srv.writes().map((c) => c.path)).toEqual(['/api/setup']);
    expectJSONWrites(srv.writes());
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('shows the server error and clears the secrets', async () => {
    fakeServer({
      'GET /api/setup': required,
      'POST /api/setup': { status: 403, body: { error: 'The setup token is invalid or has expired.' } },
    });
    start();
    await screen.findByLabelText('Setup token');
    await fill();
    await submit();
    expect(await screen.findByRole('alert')).toHaveTextContent('The setup token is invalid or has expired.');
    expect(valueOf('Admin username')).toBe('root-admin');
    expectSecretsCleared();
  });

  it('refuses mismatched repeats without calling the server and clears the secrets', async () => {
    const srv = fakeServer({ 'GET /api/setup': required });
    start();
    await screen.findByLabelText('Setup token');
    await fill('something else 1');
    await submit();
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.getByLabelText('Repeat the vault passphrase')).toHaveAccessibleDescription('The passphrases do not match.');
    expect(srv.writes()).toHaveLength(0);
    expectSecretsCleared();
  });
});

describe('sealed vault', () => {
  function signedInAs(body: unknown, extra: Record<string, Reply | Reply[]> = {}) {
    return fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': { status: 200, body },
      'GET /api/vault/status': [sealed, unsealed],
      ...extra,
    });
  }

  async function unseal(passphrase: string) {
    await screen.findByRole('heading', { name: 'The vault is sealed' });
    expect(screen.getByLabelText('Vault passphrase')).toHaveAttribute('autocomplete', 'section-vault current-password');
    await type('Vault passphrase', passphrase);
    await fireEvent.click(screen.getByRole('button', { name: 'Unseal vault' }));
  }

  it('tells other users to ask an admin and offers no unseal form', async () => {
    signedInAs(operator);
    start();
    expect(await screen.findByRole('heading', { name: 'The vault is sealed' })).toBeInTheDocument();
    expect(screen.getByText(/connections are disabled/)).toBeInTheDocument();
    expect(screen.getByText(/Ask an instance admin/)).toBeInTheDocument();
    expect(screen.queryByLabelText('Vault passphrase')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Unseal vault' })).not.toBeInTheDocument();
    expect(screen.getByText('Workspace content')).toBeInTheDocument();
  });

  it('lets an admin unseal, then hides the banner', async () => {
    const srv = signedInAs(admin, { 'POST /api/vault/unseal': { status: 204 } });
    start();
    await unseal('vault passphrase 1');
    await waitFor(() => expect(screen.queryByText('The vault is sealed')).not.toBeInTheDocument());
    expect(srv.bodyOf('POST', '/api/vault/unseal')).toEqual({ passphrase: 'vault passphrase 1' });
    expect(srv.calls.filter((c) => c.path === '/api/vault/status')).toHaveLength(2);
    expectJSONWrites(srv.writes());
  });

  it('offers a new passphrase after the recovery key, though the banner is gone', async () => {
    const srv = signedInAs(admin, { 'POST /api/vault/unseal': { status: 204 }, 'POST /api/vault/passphrase': { status: 204 } });
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Use the recovery key' }));
    await type('Recovery key', 'lrk1-typed');
    await fireEvent.click(screen.getByRole('button', { name: 'Unseal vault' }));
    await waitFor(() => expect(screen.queryByText('The vault is sealed')).not.toBeInTheDocument());
    await type('New passphrase', 'a-new-passphrase');
    await type('Repeat the new passphrase', 'a-new-passphrase');
    await fireEvent.click(screen.getByRole('button', { name: 'Set new passphrase' }));
    expect(await screen.findByText('The vault passphrase was changed.')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Set a new vault passphrase' })).not.toBeInTheDocument();
    expect(srv.bodyOf('POST', '/api/vault/passphrase')).toEqual({ recoveryKey: 'lrk1-typed', newPassphrase: 'a-new-passphrase' });
  });

  it('shows a wrong passphrase and clears the field', async () => {
    const srv = signedInAs(admin, {
      'POST /api/vault/unseal': { status: 400, body: { error: 'The unseal passphrase is wrong.' } },
    });
    start();
    await unseal('not it at all');
    expect(await screen.findByRole('alert')).toHaveTextContent('The unseal passphrase is wrong.');
    expect(valueOf('Vault passphrase')).toBe('');
    expect(screen.getByRole('heading', { name: 'The vault is sealed' })).toBeInTheDocument();
    expect(srv.calls.filter((c) => c.path === '/api/vault/status')).toHaveLength(1);
  });

  it('fetches the status again after a 409', async () => {
    const srv = signedInAs(admin, {
      'POST /api/vault/unseal': { status: 409, body: { error: 'The vault is already unsealed.' } },
    });
    start();
    await unseal('vault passphrase 1');
    await waitFor(() => expect(screen.queryByText('The vault is sealed')).not.toBeInTheDocument());
    expect(srv.calls.filter((c) => c.path === '/api/vault/status')).toHaveLength(2);
  });

  it('drops a vault status from before a logout and a new sign-in', async () => {
    // The held first status is answered last, so it gets "sealed"; the new
    // session's status gets "unsealed".
    signedInAs(operator, {
      'GET /api/vault/status': [unsealed, sealed],
      'POST /api/logout': { status: 204 },
      'POST /api/login': { status: 200, body: admin },
    });
    const inner = fetch;
    let release: (() => void) | undefined;
    vi.stubGlobal('fetch', (path: string, init?: RequestInit) =>
      path === '/api/vault/status' && !release
        ? new Promise<Response>((resolve) => (release = () => resolve(inner(path, init))))
        : inner(path, init),
    );
    start();
    await screen.findByText('Workspace content');
    await fireEvent.click(screen.getByRole('button', { name: 'Log out' }));
    await screen.findByRole('heading', { name: 'Sign in' });
    await type('Username', 'root-admin');
    await type('Password', 'admin password 1');
    await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await screen.findByText('root-admin');
    release!();
    await new Promise((r) => setTimeout(r, 50));
    expect(screen.queryByText('The vault is sealed')).not.toBeInTheDocument();
  });
});

describe('login and logout', () => {
  async function login(password = 'admin password 1') {
    await type('Username', 'root-admin');
    await type('Password', password);
    await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
  }

  it('signs in, then logs out without leaving anything in storage', async () => {
    const srv = fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': noSession,
      'POST /api/login': { status: 200, body: admin },
      'POST /api/logout': { status: 204 },
      'GET /api/vault/status': unsealed,
    });
    start();
    await screen.findByRole('heading', { name: 'Sign in' });
    expect(screen.getByLabelText('Password')).toHaveAttribute('autocomplete', 'current-password');
    await login();
    expect(await screen.findByText('Workspace content')).toBeInTheDocument();
    expect(srv.bodyOf('POST', '/api/login')).toEqual({ username: 'root-admin', password: 'admin password 1' });

    await fireEvent.click(screen.getByRole('button', { name: 'Log out' }));
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(valueOf('Password')).toBe('');
    expect(srv.writes().map((c) => c.path)).toEqual(['/api/login', '/api/logout']);
    expectJSONWrites(srv.writes());
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    expect(window.location.href).not.toContain('password');
    expect(document.cookie).toBe('');
  });

  it('shows the server message and clears the password', async () => {
    fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': noSession,
      'POST /api/login': { status: 401, body: { error: 'The username or password is wrong.' } },
    });
    start();
    await screen.findByRole('heading', { name: 'Sign in' });
    await login('wrong password');
    expect(await screen.findByRole('alert')).toHaveTextContent('The username or password is wrong.');
    expect(valueOf('Password')).toBe('');
    expect(valueOf('Username')).toBe('root-admin');
  });

  it('shows the wait after a 429', async () => {
    fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': noSession,
      'POST /api/login': {
        status: 429,
        body: { error: 'Too many attempts. Wait and try again.' },
        headers: { 'Retry-After': '900' },
      },
    });
    start();
    await screen.findByRole('heading', { name: 'Sign in' });
    await login();
    expect(await screen.findByRole('alert')).toHaveTextContent('You can try again in 15 minutes.');
  });

  it('keeps the user signed in when logout fails', async () => {
    fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': { status: 200, body: operator },
      'GET /api/vault/status': unsealed,
      'POST /api/logout': { status: 500, body: { error: 'Something went wrong on the server.' } },
    });
    start();
    await screen.findByText('Workspace content');
    await fireEvent.click(screen.getByRole('button', { name: 'Log out' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('You are still signed in. Something went wrong on the server.');
    expect(screen.getByText('Workspace content')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Log out' })).toBeInTheDocument();
  });

  it('clears the password when the server cannot be reached', async () => {
    fakeServer({ 'GET /api/setup': setupDone, 'GET /api/session': noSession });
    start();
    await screen.findByRole('heading', { name: 'Sign in' });
    // No route for POST /api/login: the fake fetch rejects like a network error.
    await login();
    expect(await screen.findByRole('alert')).toHaveTextContent('cannot be reached');
    expect(valueOf('Password')).toBe('');
  });
});

describe('password change', () => {
  const newSecrets = ['New password', 'Repeat the new password'];

  async function change(current: string, label = 'One-time password', repeat = 'new password 12') {
    await type(label, current);
    await type('New password', 'new password 12');
    await type('Repeat the new password', repeat);
    await fireEvent.click(screen.getByRole('button', { name: 'Change password' }));
  }

  function expectCleared(label = 'One-time password') {
    for (const l of [label, ...newSecrets]) expect(valueOf(l)).toBe('');
  }

  function forced(extra: Record<string, Reply | Reply[]> = {}) {
    return fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': { status: 200, body: resetAdmin },
      'GET /api/vault/status': unsealed,
      ...extra,
    });
  }

  it('sends a session that must change its password straight to the form, with nothing else', async () => {
    const srv = forced();
    start();
    expect(await screen.findByRole('heading', { name: 'Choose a new password' })).toBeInTheDocument();
    expect(screen.queryByText('Workspace content')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Cancel' })).not.toBeInTheDocument();
    // The top bar offers only "Log out"; the one "Change password" is the submit.
    expect(screen.getAllByRole('button', { name: 'Change password' })).toHaveLength(1);
    expect(screen.getByRole('button', { name: 'Log out' })).toBeInTheDocument();
    const autocomplete: Record<string, string> = {
      'One-time password': 'current-password',
      'New password': 'new-password',
      'Repeat the new password': 'new-password',
    };
    for (const [label, value] of Object.entries(autocomplete)) {
      expect(screen.getByLabelText(label)).toHaveAttribute('autocomplete', value);
      expect(screen.getByLabelText(label)).toHaveAttribute('type', 'password');
    }
    const user = document.querySelector<HTMLInputElement>('input[autocomplete="username"]')!;
    expect(user.value).toBe('root-admin');
    expect(user.hidden).toBe(true);
    // The server refuses everything else for this session; the app does not ask.
    await new Promise((r) => setTimeout(r, 20));
    expect(srv.calls.map((c) => c.path)).toEqual(['/api/desktop', '/api/setup', '/api/session']);
  });

  it('sends a login with the one-time password to the form', async () => {
    fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': noSession,
      'POST /api/login': { status: 200, body: resetAdmin },
    });
    start();
    await screen.findByRole('heading', { name: 'Sign in' });
    await type('Username', 'root-admin');
    await type('Password', 'ONETIMEPASSWORD');
    await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByRole('heading', { name: 'Choose a new password' })).toBeInTheDocument();
    expect(screen.queryByText('Workspace content')).not.toBeInTheDocument();
  });

  it('opens the workspace once the forced change succeeds', async () => {
    const srv = forced({ 'POST /api/password': { status: 200, body: admin } });
    start();
    await screen.findByRole('heading', { name: 'Choose a new password' });
    await change('ONETIMEPASSWORD');
    expect(await screen.findByText('Workspace content')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('Your password was changed.');
    expect(srv.bodyOf('POST', '/api/password')).toEqual({
      currentPassword: 'ONETIMEPASSWORD',
      newPassword: 'new password 12',
    });
    expectJSONWrites(srv.writes());
    await waitFor(() => expect(fetch).toHaveBeenCalledWith('/api/vault/status', expect.anything()));
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
  });

  it('stays on the form when the new session still requires a change', async () => {
    forced({ 'POST /api/password': { status: 200, body: resetAdmin } });
    start();
    await screen.findByRole('heading', { name: 'Choose a new password' });
    await change('ONETIMEPASSWORD');
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.getByRole('heading', { name: 'Choose a new password' })).toBeInTheDocument();
    expect(screen.queryByText('Workspace content')).not.toBeInTheDocument();
  });

  it('shows a wrong current password, clears the secrets and keeps the form', async () => {
    forced({ 'POST /api/password': { status: 403, body: { error: 'The current password is wrong.' } } });
    start();
    await screen.findByRole('heading', { name: 'Choose a new password' });
    await change('wrong one');
    expect(await screen.findByRole('alert')).toHaveTextContent('The current password is wrong.');
    expectCleared();
    expect(screen.queryByText('Workspace content')).not.toBeInTheDocument();
  });

  it('shows the wait after a 429', async () => {
    forced({
      'POST /api/password': {
        status: 429,
        body: { error: 'Too many attempts. Wait and try again.' },
        headers: { 'Retry-After': '900' },
      },
    });
    start();
    await screen.findByRole('heading', { name: 'Choose a new password' });
    await change('ONETIMEPASSWORD');
    expect(await screen.findByRole('alert')).toHaveTextContent('You can try again in 15 minutes.');
  });

  it('refuses mismatched new passwords without calling the server', async () => {
    const srv = forced();
    start();
    await screen.findByRole('heading', { name: 'Choose a new password' });
    await change('ONETIMEPASSWORD', 'One-time password', 'something else 1');
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.getByLabelText('Repeat the new password')).toHaveAccessibleDescription('The new passwords do not match.');
    expect(srv.writes()).toHaveLength(0);
    expectCleared();
  });

  it('returns to login with the reason after a 409', async () => {
    forced({
      'POST /api/password': { status: 409, body: { error: 'Your password was changed elsewhere meanwhile. Sign in again.' } },
    });
    start();
    await screen.findByRole('heading', { name: 'Choose a new password' });
    await change('ONETIMEPASSWORD');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('changed elsewhere meanwhile');
    expect(screen.queryByRole('button', { name: 'Log out' })).not.toBeInTheDocument();
  });

  it('ends the new session when the change succeeds after Log out', async () => {
    const srv = forced({ 'POST /api/password': { status: 200, body: admin }, 'POST /api/logout': { status: 204 } });
    const inner = fetch;
    let release: (() => void) | undefined;
    vi.stubGlobal('fetch', (path: string, init?: RequestInit) =>
      path === '/api/password'
        ? new Promise<Response>((resolve) => (release = () => resolve(inner(path, init))))
        : inner(path, init),
    );
    start();
    await screen.findByRole('heading', { name: 'Choose a new password' });
    await change('ONETIMEPASSWORD');
    await fireEvent.click(screen.getByRole('button', { name: 'Log out' }));
    await screen.findByRole('heading', { name: 'Sign in' });
    release!();
    await waitFor(() => expect(srv.writes().map((c) => c.path)).toEqual(['/api/logout', '/api/password', '/api/logout']));
    expect(screen.getByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.queryByText('Workspace content')).not.toBeInTheDocument();
  });

  it('keeps an open password form when the expiry check finds the session still valid', async () => {
    const soon = { ...operator, expiresAt: new Date(Date.now() + 50).toISOString() };
    fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': [{ status: 200, body: soon }, { status: 200, body: operator }],
      'GET /api/vault/status': unsealed,
    });
    start();
    await screen.findByText('Workspace content');
    await chooseItem('oper', 'Change password');
    await type('Current password', 'typed already');
    await new Promise((r) => setTimeout(r, 1300));
    expect(screen.getByRole('heading', { name: 'Change password' })).toBeInTheDocument();
    expect(valueOf('Current password')).toBe('typed already');
  });

  it('returns to login on a 401', async () => {
    forced({ 'POST /api/password': { status: 401, body: { error: 'Sign in to continue.' } } });
    start();
    await screen.findByRole('heading', { name: 'Choose a new password' });
    await change('ONETIMEPASSWORD');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
  });

  it('lets a signed-in user change the password from the workspace, or cancel', async () => {
    const srv = fakeServer({
      'GET /api/setup': setupDone,
      'GET /api/session': { status: 200, body: operator },
      'GET /api/vault/status': unsealed,
      'POST /api/password': { status: 200, body: operator },
    });
    start();
    const content = await screen.findByText('Workspace content');
    await chooseItem('oper', 'Change password');
    expect(await screen.findByRole('heading', { name: 'Change password' })).toBeInTheDocument();
    // Kept mounted, hidden: terminals must survive the form.
    expect(content).not.toBeVisible();
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(content).toBeVisible();
    expect(srv.writes()).toHaveLength(0);

    await chooseItem('oper', 'Change password');
    await screen.findByRole('heading', { name: 'Change password' });
    await change('old password 12', 'Current password');
    // The content stays mounted behind the form, so wait for the outcome.
    expect(await screen.findByRole('status')).toHaveTextContent('Your other sessions were signed out.');
    expect(screen.getByText('Workspace content')).toBeVisible();
    expect(srv.bodyOf('POST', '/api/password')).toEqual({
      currentPassword: 'old password 12',
      newPassword: 'new password 12',
    });
  });
});

describe('discovery link', () => {
  const session = { 'GET /api/setup': setupDone, 'GET /api/session': { status: 200, body: operator }, 'GET /api/vault/status': unsealed };
  const member = (role: string): Reply => ({ status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', role }] } });

  it('is shown to an operator', async () => {
    fakeServer({ ...session, 'GET /api/workspaces': member('operator') });
    start();
    await screen.findByRole('link', { name: 'Run command' });
    expect(within(await openMenu('More')).getByRole('menuitem', { name: 'Discover devices' })).toHaveAttribute('href', '/discovery');
  });

  it('counts new and changed devices of unopened scheduled runs, and counts again once one is opened (T9.8b)', async () => {
    fakeServer({
      ...session,
      'GET /api/workspaces': member('operator'),
      'GET /api/workspaces/w1/discovery/unseen': [
        { status: 200, body: { count: 3 } },
        { status: 200, body: { count: 0 } },
      ],
    });
    start();
    expect(await screen.findByRole('link', { name: 'Discover devices 3 new' })).toHaveAttribute('href', '/discovery');
    window.dispatchEvent(new CustomEvent('lumarack:discovery-seen'));
    await waitFor(() => expect(screen.queryByRole('link', { name: /Discover devices/ })).not.toBeInTheDocument());
  });

  it('is not shown to a viewer', async () => {
    const server = fakeServer({ ...session, 'GET /api/workspaces': member('viewer') });
    start();
    await screen.findByRole('link', { name: 'Hosts' });
    await waitFor(() => expect(server.calls.some((c) => c.path === '/api/workspaces')).toBe(true));
    expect(itemNames(await openMenu('More'))).not.toContain('Discover devices');
  });
});

describe('run command and members links (T9.3c)', () => {
  const session = { 'GET /api/setup': setupDone, 'GET /api/session': { status: 200, body: operator }, 'GET /api/vault/status': unsealed };
  const member = (role: string): Reply => ({ status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', role }] } });

  it('shows Run command to an operator and Members to a workspace admin only', async () => {
    fakeServer({ ...session, 'GET /api/workspaces': member('operator') });
    const { unmount } = start();
    expect(await screen.findByRole('link', { name: 'Run command' })).toHaveAttribute('href', '/runs');
    expect(itemNames(await openMenu('oper'))).not.toContain('Members');
    unmount();
    vi.unstubAllGlobals();
    fakeServer({ ...session, 'GET /api/workspaces': member('admin') });
    start();
    await screen.findByText('Workspace content');
    await waitFor(async () => {
      const menu = await openMenu('oper');
      const members = within(menu).queryByRole('menuitem', { name: 'Members' });
      if (!members) await fireEvent.keyDown(menu, { key: 'Escape' });
      expect(members).toHaveAttribute('href', '/members');
    });
  });
});

describe('administration link', () => {
  const base = {
    'GET /api/setup': setupDone,
    'GET /api/vault/status': unsealed,
    'GET /api/workspaces': { status: 200, body: { workspaces: [] } },
  };

  it('is shown to an instance admin', async () => {
    fakeServer({ ...base, 'GET /api/session': { status: 200, body: admin } });
    start();
    await screen.findByText('Workspace content');
    const menu = await openMenu('root-admin');
    expect(within(menu).getByRole('menuitem', { name: 'Administration' })).toHaveAttribute('href', '/admin');
  });

  it('is not shown to anyone else', async () => {
    fakeServer({ ...base, 'GET /api/session': { status: 200, body: operator } });
    start();
    await screen.findByRole('link', { name: 'Hosts' });
    expect(itemNames(await openMenu('oper'))).not.toContain('Administration');
  });
});

describe('desktop app', () => {
  const local = {
    user: { id: 'u-local', username: 'local', instanceAdmin: true },
    expiresAt: '2026-12-01T12:00:00Z',
    passwordChangeRequired: false,
    csrfToken: 'csrf-local',
  };
  const desktop = (over: Record<string, unknown> = {}): Reply => ({
    status: 200,
    body: { setupRequired: false, keychainAvailable: true, keychainEnabled: false, vault: 'unsealed', ...over },
  });
  const noWorkspaces: Reply = { status: 200, body: { workspaces: [] } };

  it('shows desktop setup, keychain off by default, and clears the passphrase', async () => {
    const srv = fakeServer({
      'GET /api/desktop': [desktop({ setupRequired: true }), desktop()],
      'POST /api/desktop/setup': { status: 201, body: { keychainEnabled: false } },
      'GET /api/session': { status: 200, body: local },
      'GET /api/vault/status': unsealed,
      'GET /api/workspaces': noWorkspaces,
    });
    start();
    expect(await screen.findByRole('heading', { name: 'Set up Lumarack' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Setup token')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Admin username')).not.toBeInTheDocument();
    const box = screen.getByRole('checkbox', { name: /Unlock with the system keychain/ });
    expect(box).not.toBeChecked();
    await type('Vault passphrase', 'correct horse battery');
    await type('Repeat the vault passphrase', 'correct horse battery');
    await fireEvent.click(box);
    await fireEvent.click(screen.getByRole('button', { name: 'Set up' }));
    expect(await screen.findByText('Workspace content')).toBeInTheDocument();
    expect(srv.bodyOf('POST', '/api/desktop/setup')).toEqual({ passphrase: 'correct horse battery', keychain: true });
    expect(srv.calls.some((c) => c.path === '/api/setup')).toBe(false);
  });

  it('refuses passphrases that differ, without sending them', async () => {
    const srv = fakeServer({ 'GET /api/desktop': desktop({ setupRequired: true }) });
    start();
    await screen.findByRole('heading', { name: 'Set up Lumarack' });
    await type('Vault passphrase', 'correct horse battery');
    await type('Repeat the vault passphrase', 'correct horse batterz');
    await fireEvent.click(screen.getByRole('button', { name: 'Set up' }));
    expect(await screen.findByText('The passphrases do not match.')).toBeInTheDocument();
    expect(valueOf('Vault passphrase')).toBe('');
    expect(srv.writes()).toHaveLength(0);
  });

  it.each([true, false])('names no keychain of one platform only (available: %s)', async (keychainAvailable) => {
    fakeServer({ 'GET /api/desktop': desktop({ setupRequired: true, keychainAvailable }) });
    start();
    const box = await screen.findByRole('checkbox', { name: /Unlock with the system keychain/ });
    expect((box as HTMLInputElement).disabled).toBe(!keychainAvailable);
    const text = document.body.textContent!.replace(/\s+/g, ' ');
    expect(text.replaceAll('Windows Credential Manager, or the Secret Service on Linux', '')).not.toContain('Windows');
  });

  it('shows the warning when the keychain could not be turned on', async () => {
    fakeServer({
      'GET /api/desktop': desktop({ setupRequired: true }),
      'POST /api/desktop/setup': { status: 201, body: { keychainEnabled: false, warning: 'Windows could not store the key.' } },
    });
    start();
    await screen.findByRole('heading', { name: 'Set up Lumarack' });
    await type('Vault passphrase', 'correct horse battery');
    await type('Repeat the vault passphrase', 'correct horse battery');
    await fireEvent.click(screen.getByRole('button', { name: 'Set up' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('the system keychain could not store the unseal key');
    expect(screen.getByRole('alert')).not.toHaveTextContent('Windows');
    expect(screen.getByRole('button', { name: 'Continue' })).toBeInTheDocument();
  });

  it('offers Lock instead of Log out and the password change, and locks', async () => {
    const srv = fakeServer({
      'GET /api/desktop': desktop(),
      'GET /api/session': { status: 200, body: local },
      'GET /api/vault/status': [unsealed, sealed],
      'GET /api/workspaces': noWorkspaces,
      'POST /api/desktop/lock': { status: 204 },
    });
    start();
    const lock = await screen.findByRole('button', { name: 'Lock' });
    expect(screen.queryByRole('button', { name: 'Log out' })).not.toBeInTheDocument();
    expect(itemNames(await openMenu('local'))).not.toContain('Change password');
    await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    await waitFor(() => expect(lock).toBeEnabled());
    await fireEvent.click(lock);
    expect(await screen.findByText('The vault is sealed')).toBeInTheDocument();
    expect(srv.writes().map((w) => w.path)).toEqual(['/api/desktop/lock']);
    expect(new Headers(srv.writes()[0].init.headers).get('X-CSRF-Token')).toBe('csrf-local');
  });

  it('starts over on a 401 instead of showing login', async () => {
    const srv = fakeServer({
      'GET /api/desktop': desktop(),
      'GET /api/session': [{ status: 200, body: local }, { status: 200, body: local }],
      'GET /api/vault/status': [noSession, unsealed],
      'GET /api/workspaces': noWorkspaces,
    });
    start();
    await waitFor(() => expect(srv.calls.filter((c) => c.path === '/api/desktop')).toHaveLength(2));
    expect(await screen.findByText('Workspace content')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Sign in' })).not.toBeInTheDocument();
  });

  it('fails visibly when the desktop status cannot be read', async () => {
    fakeServer({ 'GET /api/desktop': { status: 500, body: { error: 'Something went wrong. Try again.' } } });
    start();
    expect(await screen.findByRole('alert')).toHaveTextContent('Something went wrong');
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
  });
});

describe('user menu', () => {
  const signedIn = (session: unknown, role: string) => ({
    'GET /api/setup': setupDone,
    'GET /api/session': { status: 200, body: session },
    'GET /api/vault/status': unsealed,
    'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', role }] } },
  });
  /** The menu once the role is read (the Run command link shows it was). */
  async function menuOf(username: string) {
    await screen.findByRole('link', { name: 'Run command' });
    return openMenu(username);
  }
  const sections = () => within(screen.getByRole('navigation', { name: 'Sections' })).getAllByRole('link').map((a) => a.textContent!.trim());
  const links = ['Hosts', 'Host status', 'Run command'];

  it('holds the account entries on the web, and only the section links stay in the bar', async () => {
    fakeServer(signedIn(operator, 'operator'));
    start();
    const menu = await menuOf('oper');
    expect(itemNames(menu)).toEqual(['Account', 'Change password', 'Settings', 'Highlighting', 'Workspace settings', 'Reports', 'About']);
    expect(within(menu).getByRole('menuitem', { name: 'Workspace settings' })).toHaveAttribute('href', '/workspace-settings');
    expect(within(menu).getByRole('menuitem', { name: 'Account' })).toHaveAttribute('href', '/account');
    expect(sections()).toEqual(links);
    expect(screen.getByRole('button', { name: 'Log out' })).toBeInTheDocument();
  });

  it('adds Members and Administration for those who may, keeping the open workspace', async () => {
    history.replaceState(null, '', '/?w=w1&host=h1');
    fakeServer(signedIn(admin, 'admin'));
    start();
    const menu = await menuOf('root-admin');
    expect(itemNames(menu)).toEqual(['Account', 'Change password', 'Settings', 'Highlighting', 'Workspace settings', 'Members', 'Reports', 'Audit log', 'Administration', 'About']);
    expect(within(menu).getByRole('menuitem', { name: 'Workspace settings' })).toHaveAttribute('href', '/workspace-settings?w=w1');
    expect(within(menu).getByRole('menuitem', { name: 'Members' })).toHaveAttribute('href', '/members?w=w1');
    expect(within(menu).getByRole('menuitem', { name: 'Administration' })).toHaveAttribute('href', '/admin?w=w1');
    expect(sections()).toEqual(links);
    history.replaceState(null, '', '/');
  });

  it('has no account or members entries in the desktop app', async () => {
    fakeServer({
      ...signedIn(admin, 'admin'),
      'GET /api/desktop': { status: 200, body: { setupRequired: false, keychainAvailable: true, keychainEnabled: false, vault: 'unsealed' } },
    });
    start();
    const menu = await menuOf('root-admin');
    expect(itemNames(menu)).toEqual(['Settings', 'Highlighting', 'Workspace settings', 'Reports', 'Audit log', 'Administration', 'About']);
    expect(screen.getByRole('button', { name: 'Lock' })).toBeInTheDocument();
  });

  it('offers the reports to every member, and the audit log to workspace admins', async () => {
    history.replaceState(null, '', '/?w=w1');
    fakeServer(signedIn(operator, 'admin'));
    start();
    const menu = await menuOf('oper');
    expect(within(menu).getByRole('menuitem', { name: 'Reports' })).toHaveAttribute('href', '/reports?w=w1');
    expect(within(menu).getByRole('menuitem', { name: 'Audit log' })).toHaveAttribute('href', '/audit?w=w1');
    history.replaceState(null, '', '/');
  });

  it('offers neither without a workspace, but About is always last', async () => {
    fakeServer({ ...signedIn(operator, 'viewer'), 'GET /api/workspaces': { status: 200, body: { workspaces: [] } } });
    start();
    await screen.findByText('Workspace content');
    expect(itemNames(await openMenu('oper'))).toEqual(['Account', 'Change password', 'Settings', 'Highlighting', 'Workspace settings', 'About']);
  });

  it('toggles the theme', async () => {
    fakeServer(signedIn(operator, 'operator'));
    start();
    await screen.findByText('Workspace content');
    const before = document.documentElement.dataset.theme;
    await fireEvent.click(screen.getByRole('button', { name: 'Switch to dark theme' }));
    expect(document.documentElement.dataset.theme).not.toBe(before);
    expect(await screen.findByRole('button', { name: 'Switch to light theme' })).toBeInTheDocument();
  });

  it.each([
    ['admin', ['Schedules', 'Runbooks', 'Alerts', 'Credential profiles', 'Discover devices', 'Recordings']],
    ['operator', ['Schedules', 'Runbooks', 'Credential profiles', 'Discover devices', 'Recordings']],
    ['viewer', ['Credential profiles', 'Recordings']],
  ])('keeps every other page under More for the role %s, with the open workspace', async (role, want) => {
    history.replaceState(null, '', '/?w=w1');
    fakeServer(signedIn(operator, role));
    start();
    await screen.findByRole('link', { name: role === 'viewer' ? 'Host status' : 'Run command' });
    const menu = await openMenu('More');
    expect(itemNames(menu)).toEqual(want);
    expect(within(menu).getByRole('menuitem', { name: 'Recordings' })).toHaveAttribute('href', '/recordings?w=w1');
    history.replaceState(null, '', '/');
  });

  it('marks the page on screen in the bar', async () => {
    fakeServer(signedIn(operator, 'operator'));
    start();
    const nav = await screen.findByRole('navigation', { name: 'Sections' });
    expect(within(nav).getByRole('link', { current: 'page' })).toHaveTextContent('Hosts');
  });
});
