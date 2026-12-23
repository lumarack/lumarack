// What a window does with what another one said: a sign-out or a desktop Lock.
import { render, screen, waitFor } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import AppShell from './AppShell.svelte';
import HoldHarness from './HoldHarness.test-util.svelte';

const children = createRawSnippet(() => ({ render: () => '<p>Workspace content</p>' }));
const unsealed: Reply = { status: 200, body: { state: 'unsealed' } };
const sealed: Reply = { status: 200, body: { state: 'sealed' } };
const web: Record<string, Reply | Reply[]> = {
  'GET /api/setup': { status: 404 },
  'GET /api/session': { status: 200, body: operator },
  'GET /api/vault/status': unsealed,
  'GET /api/workspaces': { status: 200, body: { workspaces: [] } },
};
const desktop = (vault: Reply[]): Record<string, Reply | Reply[]> => ({
  'GET /api/desktop': { status: 200, body: { setupRequired: false, keychainAvailable: true, keychainEnabled: false, vault: 'unsealed' } },
  'GET /api/session': { status: 200, body: operator },
  'GET /api/vault/status': vault,
  'GET /api/workspaces': { status: 200, body: { workspaces: [] } },
});

const channels: BroadcastChannel[] = [];
function say(message: string) {
  const ch = new BroadcastChannel('lumarack-session');
  channels.push(ch);
  ch.postMessage(message);
}

afterEach(() => {
  channels.splice(0).forEach((c) => c.close());
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('another window', () => {
  it('signs this one out, and says when recovery codes were on screen', async () => {
    fakeServer(web);
    render(HoldHarness);
    await screen.findByText('Recovery codes shown');
    say('signed-out');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('before the recovery codes were saved');
    expect(screen.queryByText('Recovery codes shown')).toBeNull();
  });

  it('signs this one out without a message otherwise', async () => {
    fakeServer(web);
    render(AppShell, { children });
    await screen.findByText('Workspace content');
    say('signed-out');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('locked: reads the vault until it says sealed', async () => {
    const server = fakeServer(desktop([unsealed, unsealed, unsealed, sealed]));
    render(AppShell, { children });
    await screen.findByText('Workspace content');
    const reads = () => server.calls.filter((c) => c.path === '/api/vault/status').length;
    await waitFor(() => expect(reads()).toBe(1));
    vi.useFakeTimers();
    say('lock');
    await vi.waitFor(() => expect(vi.getTimerCount()).toBeGreaterThan(0));
    await vi.advanceTimersByTimeAsync(3000);
    expect(screen.getByText('The vault is sealed')).toBeInTheDocument();
    await vi.advanceTimersByTimeAsync(30_000);
    expect(reads()).toBe(4);
  });

  it('locked: gives up after ten reads if the vault never says sealed', async () => {
    const server = fakeServer(desktop([unsealed]));
    render(AppShell, { children });
    await screen.findByText('Workspace content');
    const reads = () => server.calls.filter((c) => c.path === '/api/vault/status').length;
    await waitFor(() => expect(reads()).toBe(1));
    vi.useFakeTimers();
    say('lock');
    await vi.waitFor(() => expect(vi.getTimerCount()).toBeGreaterThan(0));
    await vi.advanceTimersByTimeAsync(60_000);
    expect(reads()).toBe(11);
  });
});
