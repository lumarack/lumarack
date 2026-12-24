import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer } from '../fake-server.test-util';
import SettingsScreen from './SettingsScreen.svelte';

const path = '/api/prefs/settings';

function start() {
  const server = fakeServer({
    [`GET ${path}`]: { status: 200, body: { settings: { theme: 'nonsense', scrollback: 2000, copyOnSelect: true } } },
    [`PUT ${path}`]: { status: 204 },
    [`DELETE ${path}`]: { status: 204 },
    'GET /api/workspaces': { status: 200, body: { workspaces: [] } },
  });
  render(SettingsScreen, { context: apiContext(new Api(() => {})) });
  return server;
}

afterEach(() => {
  delete document.documentElement.dataset.theme;
  localStorage.clear();
});

describe('the Settings page', () => {
  it('shows what is stored, and saves each change with the rest', async () => {
    const server = start();
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>('Scrollback lines').value).toBe('2000'));
    expect(screen.getByLabelText<HTMLSelectElement>('Theme').value).toBe('system');
    await fireEvent.change(screen.getByLabelText('Theme'), { target: { value: 'midnight' } });
    expect(document.documentElement.dataset.theme).toBe('midnight');
    await waitFor(() => expect(server.bodyOf('PUT', path)).toEqual({ theme: 'midnight', scrollback: 2000, copyOnSelect: true }));
  });

  it('shows the third-party notices without leaving the page', async () => {
    start();
    const link = screen.getByRole('link', { name: 'Third-party notices' });
    expect(link).toHaveAttribute('href', '/third-party-notices.txt');
    const read = vi.fn(async () => new Response('noVNC <b>MPL-2.0</b>'));
    vi.stubGlobal('fetch', read);
    await fireEvent.click(link);
    const dialog = await screen.findByRole('dialog', { name: 'Third-party notices' });
    await waitFor(() => expect(dialog).toHaveTextContent('noVNC <b>MPL-2.0</b>'));
    expect(dialog.querySelector('b')).toBeNull();
    vi.unstubAllGlobals();
  });

  it('refuses a number out of bounds', async () => {
    start();
    const font = screen.getByLabelText<HTMLInputElement>('Font size');
    await waitFor(() => expect(font).toBeEnabled());
    await fireEvent.change(font, { target: { value: '200' } });
    expect(await screen.findByRole('alert')).toHaveTextContent('from 8 to 32');
  });

  it('puts everything back after a confirmation', async () => {
    document.documentElement.dataset.theme = 'paper';
    const server = start();
    const lines = screen.getByLabelText<HTMLInputElement>('Scrollback lines');
    await waitFor(() => expect(lines.value).toBe('2000'));
    await fireEvent.click(screen.getByRole('button', { name: 'Reset to defaults' }));
    const dialog = await screen.findByRole('dialog', { name: 'Reset every setting?' });
    expect(within(dialog).getByRole('button', { name: 'Reset' })).toHaveClass('lr-btn--danger');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset' }));
    await waitFor(() => expect(server.bodyOf('DELETE', path)).toBeDefined());
    expect(lines.value).toBe('5000');
    expect(await screen.findByText('Every setting is back to its default.')).toBeInTheDocument();
    expect(document.documentElement.dataset.theme).toBeUndefined();
    await waitFor(() => expect(server.bodyOf('DELETE', path)).toBeDefined());
  });

  it('has Reset to defaults below the settings, as a secondary button', async () => {
    const server = start();
    const reset = screen.getByRole('button', { name: 'Reset to defaults' });
    expect(reset).toHaveClass('lr-btn--secondary');
    expect(reset.closest('header')).toBeNull();
    const about = screen.getByRole('region', { name: 'About' });
    expect(about.compareDocumentPosition(reset) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    await waitFor(() => expect(reset).toBeEnabled());
    await fireEvent.click(reset);
    const dialog = await screen.findByRole('dialog', { name: 'Reset every setting?' });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(server.writes()).toEqual([]);
  });

  it('shows the defaults, and stores an explicit false when one is turned off', async () => {
    const server = fakeServer({
      [`GET ${path}`]: { status: 200, body: { settings: {} } },
      [`PUT ${path}`]: { status: 204 },
      'GET /api/workspaces': { status: 200, body: { workspaces: [] } },
    });
    render(SettingsScreen, { context: apiContext(new Api(() => {})) });
    const copy = screen.getByLabelText<HTMLInputElement>('Copy what you select');
    const paste = screen.getByLabelText<HTMLInputElement>('Paste with the right mouse button');
    await waitFor(() => expect(copy).toBeEnabled());
    expect([copy.checked, paste.checked]).toEqual([true, true]);
    const click = screen.getByLabelText<HTMLSelectElement>('A click on a host');
    expect(click.value).toBe('details');
    expect(click.selectedOptions[0]).toHaveTextContent('(default)');
    await fireEvent.click(copy);
    await fireEvent.click(paste);
    await waitFor(() => expect(server.bodyOf('PUT', path)).toEqual({ copyOnSelect: false, rightClickPaste: false }));
    expect([copy.checked, paste.checked]).toEqual([false, false]);
  });
});

describe('searching the settings', () => {
  const box = () => screen.getByRole('searchbox', { name: 'Search settings' });
  const search = (value: string) => fireEvent.input(box(), { target: { value } });
  async function loaded() {
    start();
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>('Scrollback lines').value).toBe('2000'));
  }

  it('keeps the settings that hold every word, in any case, and counts them', async () => {
    await loaded();
    await search('TERMINAL font');
    expect(screen.getByLabelText('Font size')).toBeVisible();
    expect(screen.getByLabelText('Scrollback lines')).not.toBeVisible();
    expect(screen.getByLabelText('Theme')).not.toBeVisible();
    expect(screen.getByRole('region', { name: 'Terminal' })).toBeVisible();
    expect(screen.queryByRole('region', { name: 'Appearance' })).not.toBeInTheDocument();
  });

  it('matches help text and shows a whole section for its title', async () => {
    await loaded();
    await search('tmux');
    expect(screen.getByLabelText('Copy what you select')).toBeVisible();
    expect(screen.getByLabelText('Font size')).not.toBeVisible();
    expect(screen.getByText('1 setting matches.')).toBeInTheDocument();
    await search('appearance');
    expect(screen.getByLabelText('Theme')).toBeVisible();
    expect(screen.getByLabelText('Terminal colours')).toBeVisible();
    expect(screen.getByText('2 settings match.')).toBeInTheDocument();
  });

  it('covers the other components, the shortcuts, Set elsewhere, About and Reset', async () => {
    await loaded();
    await search('prompt style');
    expect(screen.getByLabelText('Prompt style')).toBeVisible();
    await search('command palette');
    expect(screen.getByText('Ctrl+K')).toBeVisible();
    expect(screen.getByText('Alt+Shift+T')).not.toBeVisible();
    await search('highlighting of terminal');
    expect(screen.getByText(/your user menu, Highlighting/)).toBeVisible();
    await search('licences');
    expect(screen.getByRole('link', { name: 'Third-party notices' })).toBeVisible();
    await search('reset defaults');
    expect(screen.getByRole('button', { name: 'Reset to defaults' })).toBeVisible();
    expect(screen.getByText('1 setting matches.')).toBeInTheDocument();
  });

  it.each(['recording', 'Telnet', 'server tools', 'sudo', 'Docker'])('finds the link to the workspace settings by “%s”', async (word) => {
    await loaded();
    await search(word);
    expect(screen.getByRole('link', { name: 'Workspace settings' })).toBeVisible();
    expect(screen.getByRole('link', { name: 'Workspace settings' })).toHaveAttribute('href', '/workspace-settings');
  });

  it('keeps what was typed, and clears on Escape', async () => {
    await loaded();
    const font = screen.getByLabelText<HTMLInputElement>('Font size');
    font.value = '1';
    await search('theme');
    expect(font).not.toBeVisible();
    await fireEvent.keyDown(box(), { key: 'Escape' });
    expect(box()).toHaveValue('');
    expect(screen.getByLabelText('Font size')).toBe(font);
    expect(font).toBeVisible();
    expect(font.value).toBe('1');
    expect(document.querySelector('[data-filtered]')).toBeNull();
  });

  it('goes to the first match with ArrowDown', async () => {
    await loaded();
    await search('scrollback');
    await fireEvent.keyDown(box(), { key: 'ArrowDown' });
    expect(screen.getByLabelText('Scrollback lines')).toHaveFocus();
  });

  it('says when nothing matches and offers to clear', async () => {
    await loaded();
    await search('zebra');
    expect(screen.getByText('No setting matches.')).toHaveAttribute('role', 'status');
    expect(screen.getByText('Nothing matches your search.')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Clear search' }));
    expect(box()).toHaveValue('');
    expect(box()).toHaveFocus();
    expect(screen.queryByText('Nothing matches your search.')).not.toBeInTheDocument();
  });
});

describe('recent hosts and favourites', () => {
  const two = { status: 200, body: { workspaces: [{ id: 'w1', name: 'Lab', role: 'admin' }, { id: 'w2', name: 'Prod', role: 'viewer' }] } };
  const routes = (more: Record<string, { status: number; body?: unknown }> = {}) =>
    fakeServer({
      [`GET ${path}`]: { status: 200, body: { settings: {} } },
      [`PUT ${path}`]: { status: 204 },
      'GET /api/workspaces': two,
      'GET /api/workspaces/w1/folders': { status: 200, body: { folders: [] } },
      'DELETE /api/workspaces/w1/recent': { status: 204 },
      'DELETE /api/workspaces/w2/recent': { status: 204 },
      ...more,
    });

  it('are both shown unless turned off', async () => {
    const server = routes();
    render(SettingsScreen, { context: apiContext(new Api(() => {})) });
    const recent = screen.getByLabelText<HTMLInputElement>('Show recent hosts in the host tree');
    const favourites = screen.getByLabelText<HTMLInputElement>('Show favourites in the host tree');
    await waitFor(() => expect(recent).toBeEnabled());
    expect(recent.checked).toBe(true);
    expect(favourites.checked).toBe(true);
    await fireEvent.click(recent);
    await waitFor(() => expect(server.bodyOf('PUT', path)).toEqual({ showRecent: false }));
  });

  it('clears the recent hosts of every workspace and tells an open tree', async () => {
    const server = routes();
    const told = vi.fn();
    const listen = (e: Event) => told((e as CustomEvent).detail);
    window.addEventListener('lumarack:recent-cleared', listen);
    render(SettingsScreen, { context: apiContext(new Api(() => {})) });
    await fireEvent.click(screen.getByRole('button', { name: 'Clear recent hosts' }));
    expect(await screen.findByText('Recent hosts are cleared.')).toBeInTheDocument();
    expect(server.writes().map((c) => `${c.method} ${c.path}`).sort()).toEqual([
      'DELETE /api/workspaces/w1/recent',
      'DELETE /api/workspaces/w2/recent',
    ]);
    expect(told).toHaveBeenCalledWith(['w1', 'w2']);
    window.removeEventListener('lumarack:recent-cleared', listen);
  });

  it('says which workspace was not cleared', async () => {
    routes({ 'DELETE /api/workspaces/w2/recent': { status: 500, body: { error: 'Something went wrong.' } } });
    render(SettingsScreen, { context: apiContext(new Api(() => {})) });
    await fireEvent.click(screen.getByRole('button', { name: 'Clear recent hosts' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The recent hosts of Prod were not cleared. Something went wrong.');
  });
});
