import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, type Reply } from '../fake-server.test-util';
import { shellContext, type Shell } from '../shell';
import AboutDialog from './AboutDialog.svelte';

const team = vi.hoisted(() => ({ id: '' }));
vi.mock('../team/team', async (original) => ({
  ...(await original<typeof import('../team/team')>()),
  get teamId() {
    return team.id;
  },
}));

afterEach(() => {
  team.id = '';
  vi.unstubAllGlobals();
});

const version = (v: string): Reply => ({ status: 200, body: { version: v } });
const repository = 'https://github.com/lumarack/lumarack';

async function start(routes: Record<string, Reply> = {}, over: Partial<Shell> = {}) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: admin }, 'GET /api/about': version('0.14.0-rc.1'), ...routes });
  const api = new Api(() => {});
  await api.session();
  const onClose = vi.fn();
  const shell: Shell = { logout: () => {}, instanceAdmin: () => false, ...over };
  render(AboutDialog, { context: new Map<symbol, unknown>([...apiContext(api), ...shellContext(shell)]), props: { onClose } });
  return { server, onClose };
}

const link = (name: string) => screen.getByRole('link', { name });

describe('about', () => {
  it('shows the version, the licence and links that open only on a click', async () => {
    const { server, onClose } = await start();
    expect(await screen.findByText('Version 0.14.0-rc.1')).toBeInTheDocument();
    expect(screen.getByRole('dialog', { name: 'About Lumarack' })).toHaveTextContent('AGPL-3.0');
    expect(link('Source code on GitHub')).toHaveAttribute('href', repository);
    expect(link('Release notes')).toHaveAttribute('href', `${repository}/releases/tag/v0.14.0-rc.1`);
    expect(link('Release notes')).toHaveAttribute('target', '_blank');
    expect(link('Release notes')).toHaveAttribute('rel', 'noopener noreferrer');
    expect(server.calls.every((c) => c.path.startsWith('/api/'))).toBe(true);
    expect(screen.queryByText(/team server/)).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    expect(onClose).toHaveBeenCalledOnce();
  });

  it.each(['0.0.0-dev', 'unknown', '0.14.0-rc.1-3-gabc'])('links all releases for %s', async (v) => {
    await start({ 'GET /api/about': version(v) });
    await screen.findByText(`Version ${v}`);
    expect(link('Release notes')).toHaveAttribute('href', `${repository}/releases`);
  });

  it('says that an older server does not tell its version', async () => {
    await start({ 'GET /api/about': { status: 404 } });
    expect(await screen.findByRole('alert')).toHaveTextContent('This server does not tell its version.');
  });

  it('shows why the version could not be read', async () => {
    await start({ 'GET /api/about': { status: 500, body: { error: 'Something went wrong.' } } });
    expect(await screen.findByRole('alert')).toHaveTextContent('The version could not be read. Something went wrong.');
  });

  it('asks the desktop app to open a link and shows its refusal', async () => {
    const { server } = await start(
      { 'POST /api/desktop/open-link': { status: 400, body: { error: 'The link could not be opened. Copy it instead.' } } },
      { desktop: () => true },
    );
    await fireEvent.click(link('Source code on GitHub'));
    expect(await screen.findByRole('alert')).toHaveTextContent(`Copy it instead. The address is ${repository}`);
    await waitFor(() => expect(server.bodyOf('POST', '/api/desktop/open-link')).toEqual({ url: repository }));
  });

  it('says in a team window that the version is the server’s', async () => {
    team.id = 'abcdefgh12345678';
    await start({}, { webview: () => true });
    expect(screen.getByRole('dialog')).toHaveTextContent("the version is that server's");
  });

  it('shows the third-party notices in the app', async () => {
    await start();
    vi.stubGlobal('fetch', vi.fn(async () => new Response('noVNC MPL-2.0')));
    await fireEvent.click(link('Third-party notices'));
    const dialog = await screen.findByRole('dialog', { name: 'Third-party notices' });
    await waitFor(() => expect(within(dialog).getByText('noVNC MPL-2.0')).toBeInTheDocument());
  });
});
