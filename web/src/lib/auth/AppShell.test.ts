import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { admin, fakeServer, operator, type Reply } from '../fake-server.test-util';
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
