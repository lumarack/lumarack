// Downloads as a link, and through Go's Save panel (T10.4).
import { fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createRawSnippet } from 'svelte';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext, type Shell } from '../shell';
import Download from './Download.svelte';

const from = '/api/admin/backups/b.lrbk';

async function start(shell: Partial<Shell>, reply?: Reply) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: operator }, ...(reply ? { 'POST /api/desktop/save': reply } : {}) });
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => true, ...shell })]);
  render(Download, { props: { from, name: 'b.lrbk', children: createRawSnippet(() => ({ render: () => '<span>Download</span>' })) }, context });
  return server;
}

afterEach(() => vi.unstubAllGlobals());

describe('Download', () => {
  it('is a link in the browser and in a webview with a picker', async () => {
    await start({});
    expect(screen.getByRole('link')).toHaveAttribute('href', from);
  });

  it('is a link in a webview with a picker', async () => {
    vi.stubGlobal('showSaveFilePicker', vi.fn());
    await start({ webview: () => true });
    expect(screen.getByRole('link')).toHaveAttribute('download');
  });

  it.each([{ desktop: () => true }, { webview: () => true }])('asks Go in a window without one', async (shell) => {
    const server = await start(shell, { status: 200, body: { saved: true, name: 'mine\u202e.lrbk' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Download' }));
    expect((await screen.findByRole('status')).textContent).toMatch(/^Saved as mine[^\u202e]*\.lrbk\.$/);
    expect(server.bodyOf('POST', '/api/desktop/save')).toEqual({ from, name: 'b.lrbk' });
  });

  it('says why nothing was saved', async () => {
    await start({ desktop: () => true }, { status: 404, body: { error: 'No such backup.' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Download' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('No such backup.');
  });
});
