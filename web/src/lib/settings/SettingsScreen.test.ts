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
