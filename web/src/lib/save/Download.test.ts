// Downloads as a link, and through Go's Save panel (T10.4).
import { fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createRawSnippet } from 'svelte';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext, type Shell } from '../shell';
import Download from './Download.svelte';

const from = '/api/admin/backups/b.lrbk';

async function start(shell: Partial<Shell>, reply?: Reply, more: Record<string, Reply> = {}, checked = false) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: operator }, ...(reply ? { 'POST /api/desktop/save': reply } : {}), ...more });
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => true, ...shell })]);
  render(Download, { props: { from, name: 'b.lrbk', checked, children: createRawSnippet(() => ({ render: () => '<span>Download</span>' })) }, context });
  return server;
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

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

  const get = `GET ${from}`;
  function browserDownload() {
    const clicked: { href: string; name: string }[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      clicked.push({ href: this.href, name: this.download });
    });
    URL.createObjectURL = vi.fn(() => 'blob:x');
    URL.revokeObjectURL = vi.fn();
    return clicked;
  }

  it('shows a refusal of a checked download and saves nothing', async () => {
    const clicked = browserDownload();
    await start({}, undefined, { [get]: { status: 429, body: { code: 'busy', error: 'Another search or export is still running.' } } }, true);
    const link = screen.getByRole('link', { name: 'Download' });
    expect(link).toHaveAttribute('href', from);
    // The page reads the answer itself: the browser does not follow the link.
    expect(await fireEvent.click(link)).toBe(false);
    expect(await screen.findByRole('alert')).toHaveTextContent('Another search or export is still running.');
    expect(clicked).toEqual([]);
  });

  it('hands a checked download to the browser under the name of the server', async () => {
    const clicked = browserDownload();
    await start({}, undefined, { [get]: { status: 200, text: 'a,b\n', headers: { 'Content-Disposition': 'attachment; filename="log-1.csv"' } } }, true);
    await fireEvent.click(screen.getByRole('link', { name: 'Download' }));
    expect(await screen.findByText('The download has started.')).toHaveAttribute('role', 'status');
    expect(clicked).toEqual([{ href: 'blob:x', name: 'log-1.csv' }]);
  });

  it('streams a checked download into the chosen file in a webview with a picker', async () => {
    let written = '';
    let aborted = false;
    const sink = () =>
      new WritableStream<Uint8Array>({
        write: (chunk) => void (written += new TextDecoder().decode(chunk)),
        abort: () => void (aborted = true),
      });
    vi.stubGlobal('showSaveFilePicker', vi.fn(async () => ({ name: 'mine.csv', createWritable: async () => sink() })));
    await start({ webview: () => true }, undefined, { [get]: { status: 200, text: 'a,b' } }, true);
    await fireEvent.click(screen.getByRole('link', { name: 'Download' }));
    expect(await screen.findByText('Saved as mine.csv.')).toHaveAttribute('role', 'status');
    expect(written).toBe('a,b');
    expect(aborted).toBe(false);
  });

  it('says why nothing was saved', async () => {
    await start({ desktop: () => true }, { status: 404, body: { error: 'No such backup.' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Download' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('No such backup.');
  });
});
