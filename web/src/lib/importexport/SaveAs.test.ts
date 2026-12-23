// The desktop's Save As for exports (T8.D4 Decision 2).
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import { exportFileName } from './api';
import ExportDialog from './ExportDialog.svelte';

const exportPath = (format: string) => `/api/workspaces/w1/export?format=${format}`;

/** A file the picker hands out: what is written to it, and whether it was aborted. */
function fakeFile(name: string) {
  const file = { name, written: '', closed: false, aborted: false };
  const decoder = new TextDecoder();
  const sink = new WritableStream<Uint8Array>({
    write(chunk) {
      file.written += decoder.decode(chunk, { stream: true });
    },
    close() {
      file.closed = true;
    },
    abort() {
      file.aborted = true;
    },
  });
  return { file, handle: { name, createWritable: async () => sink } };
}

async function start(desktop: boolean, routes: Record<string, Reply> = {}) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: operator }, ...routes });
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([
    ...apiContext(api),
    ...shellContext({ logout: () => {}, instanceAdmin: () => false, desktop: () => desktop }),
  ]);
  render(ExportDialog, { props: { workspace: { id: 'w1', name: 'Client A' }, onClose: () => {} }, context });
  return server;
}

afterEach(() => vi.unstubAllGlobals());

describe('save as on desktop', () => {
  it('streams the export into the file the user chose', async () => {
    const { file, handle } = fakeFile('mine.csv');
    const picker = vi.fn(async () => handle);
    vi.stubGlobal('showSaveFilePicker', picker);
    const server = await start(true, { [`GET ${exportPath('csv')}`]: { status: 200, text: '"folder","host"\n' } });
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
    await fireEvent.click(screen.getByLabelText('CSV'));
    await fireEvent.click(screen.getByRole('button', { name: 'Save CSV…' }));
    await screen.findByText('Saved as mine.csv.');
    expect(picker).toHaveBeenCalledOnce();
    const opts = (picker.mock.calls[0] as unknown[])[0] as { suggestedName: string; types: { accept: object }[] };
    expect(opts.suggestedName).toMatch(/^Client_A-inventory-\d{8}T\d{6}Z\.csv$/);
    expect(opts.types[0].accept).toEqual({ 'text/csv': ['.csv'] });
    expect(file.written).toBe('"folder","host"\n');
    expect(file.closed).toBe(true);
    // The page asked for the export itself, with no body and nothing to write.
    expect(server.calls.filter((c) => c.path.includes('/export')).map((c) => c.method)).toEqual(['GET']);
  });

  it('shows a refusal and never saves it as the file', async () => {
    const { file, handle } = fakeFile('mine.json');
    vi.stubGlobal('showSaveFilePicker', vi.fn(async () => handle));
    await start(true, { [`GET ${exportPath('json')}`]: { status: 409, body: { error: 'Another export is running.', code: 'busy' } } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save JSON…' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Another export is running. Nothing was saved to mine.json.');
    expect(file.written).toBe('');
    expect(file.aborted).toBe(true);
    expect(screen.queryByText(/Saved as/)).not.toBeInTheDocument();
  });

  it('aborts the file when the download breaks off', async () => {
    const { file, handle } = fakeFile('mine.json');
    vi.stubGlobal('showSaveFilePicker', vi.fn(async () => handle));
    await start(true);
    // A body that fails after its first bytes, as a cut-short download does.
    const broken = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new TextEncoder().encode('{"format":'));
        c.error(new TypeError('network error'));
      },
    });
    vi.stubGlobal('fetch', vi.fn(async () => new Response(broken, { status: 200 })));
    await fireEvent.click(screen.getByRole('button', { name: 'Save JSON…' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The download was interrupted');
    expect(file.aborted).toBe(true);
    expect(file.closed).toBe(false);
    expect(screen.queryByText(/Saved as/)).not.toBeInTheDocument();
  });

  it('says so when the chosen file cannot be written', async () => {
    vi.stubGlobal(
      'showSaveFilePicker',
      vi.fn(async () => ({ name: 'x.json', createWritable: async () => Promise.reject(new DOMException('denied', 'NotAllowedError')) })),
    );
    const server = await start(true);
    await fireEvent.click(screen.getByRole('button', { name: 'Save JSON…' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The file could not be written.');
    expect(server.calls.some((c) => c.path.includes('/export'))).toBe(false);
  });

  it('does nothing when the user cancels the dialog', async () => {
    vi.stubGlobal('showSaveFilePicker', vi.fn(async () => Promise.reject(new DOMException('cancelled', 'AbortError'))));
    const server = await start(true);
    await fireEvent.click(screen.getByRole('button', { name: 'Save JSON…' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save JSON…' })).toBeEnabled());
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(server.calls.some((c) => c.path.includes('/export'))).toBe(false);
  });
});

describe('native Save panel on a desktop without a picker (macOS and Linux)', () => {
  const dialogPath = '/api/desktop/save';

  it('asks Go for the panel with the route and a name, and shows the base name it saved', async () => {
    const server = await start(true, { [`POST ${dialogPath}`]: { status: 200, body: { saved: true, name: 'inv.csv' } } });
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
    await fireEvent.click(screen.getByLabelText('CSV'));
    await fireEvent.click(screen.getByRole('button', { name: 'Save CSV…' }));
    await screen.findByText('Saved as inv.csv.');
    expect(server.bodyOf('POST', dialogPath)).toEqual({ from: exportPath('csv'), name: expect.stringMatching(/^Client_A-inventory-.*\.csv$/) });
    // The page asked for no export itself: Go wrote the file.
    expect(server.calls.some((c) => c.path.includes('/export?'))).toBe(false);
  });

  it('says nothing when the user cancels', async () => {
    await start(true, { [`POST ${dialogPath}`]: { status: 200, body: { saved: false } } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save JSON…' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Save JSON…' })).toBeEnabled());
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
    expect(screen.queryByText(/Saved as/)).not.toBeInTheDocument();
  });

  it('shows a refusal', async () => {
    await start(true, { [`POST ${dialogPath}`]: { status: 409, body: { error: 'Another export is running.', code: 'busy' } } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save JSON…' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Another export is running.');
  });
});

describe('the download link stays', () => {
  it.each([
    ['on the web, even with a picker', false, true],
  ])('%s', async (_name, desktop, hasPicker) => {
    if (hasPicker) vi.stubGlobal('showSaveFilePicker', vi.fn());
    await start(desktop);
    expect(screen.getByRole('link', { name: 'Download JSON' })).toHaveAttribute('href', exportPath('json'));
    expect(screen.queryByRole('button', { name: /^Save/ })).not.toBeInTheDocument();
  });
});

describe('exportFileName', () => {
  const at = new Date('2026-12-06T09:08:07.123Z');
  it.each([
    ['Client A', 'Client_A-inventory-20261206T090807Z.json'],
    ['..\\..\\evil/<x>', '_.._evil__x_-inventory-20261206T090807Z.json'],
    ['Ümlaut‮', '_mlaut_-inventory-20261206T090807Z.json'],
    ['...', 'workspace-inventory-20261206T090807Z.json'],
  ])('%s', (name, want) => {
    expect(exportFileName(name, 'json', at)).toBe(want);
  });
});
