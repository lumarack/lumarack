import { fireEvent, render, screen } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { admin, fakeServer, operator, type Reply } from '../fake-server.test-util';
import AppShell from './AppShell.svelte';

const children = createRawSnippet(() => ({ render: () => '<p>Workspace content</p>' }));

const setupDone: Reply = { status: 404 };
const noSession: Reply = { status: 401, body: { error: 'Sign in to continue.' } };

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
  it('says when setup is required', async () => {
    fakeServer({ 'GET /api/setup': { status: 200, body: { setupRequired: true } } });
    start();
    expect(await screen.findByRole('heading', { name: 'Setup required' })).toBeInTheDocument();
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
    fakeServer({ 'GET /api/setup': setupDone, 'GET /api/session': { status: 200, body: operator } });
    start();
    expect(await screen.findByText('Workspace content')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Log out' })).toBeInTheDocument();
    expect(screen.getByText('oper')).toBeInTheDocument();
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
