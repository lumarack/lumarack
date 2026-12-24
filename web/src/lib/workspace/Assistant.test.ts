// The assistant in the workspace (R0.12): its button, palette entry and
// Explain are there only while it is on, and it opens with the chosen host.
import { fireEvent, screen, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { stubSockets } from '../terminal/fake-socket.test-util';
import { hostRow, openUnfiled, settle, start, stubOpen, ws } from './connect.test-util';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
vi.mock('../terminal/xterm', () => ({
  webglSupported: () => true,
  createXterm: async () => ({
    write() {},
    onData() {},
    onBinary() {},
    setOptions() {},
    onBell() {},
    selection: () => 'kernel: oops',
    search: () => [],
    showMatch() {},
    onLink() {},
    onLineFeed() {},
    onDirectory() {},
    altScreen: () => false,
    mark: () => null,
    onKey() {},
    onResize() {},
    onLost() {},
    fit() {},
    focus() {},
    setFontSize() {},
    dispose() {},
    setHighlightRules() {},
    setHighlighting() {},
    cols: 80,
    rows: 24,
  }),
}));

beforeEach(() => {
  localStorage.clear();
  stubSockets();
  stubOpen();
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const on = { [`GET ${ws}/assistant`]: { status: 200, body: { enabled: true, providers: [{ id: 'p1', name: 'Local', kind: 'local', address: 'a', model: 'm', default: true }] } } };

describe('the assistant in the workspace', () => {
  it('is not offered while it is off', async () => {
    await start({ more: { [`GET ${ws}/assistant`]: { status: 200, body: { enabled: false, providers: [] } } } });
    await settle();
    expect(screen.queryByRole('button', { name: 'Assistant' })).toBeNull();
  });

  it('opens from its button and from Explain on a terminal, with that host and text', async () => {
    await start({ more: on });
    await openUnfiled();
    await fireEvent.click(hostRow('db-01'));
    await settle();
    await fireEvent.click(screen.getByRole('button', { name: 'Explain selection: terminal on db-01' }));
    let dialog = await screen.findByRole('dialog', { name: 'Assistant' });
    expect(within(dialog).getByLabelText<HTMLTextAreaElement>(/^Selected text/).value).toBe('kernel: oops');
    expect(within(dialog).getByRole('button', { name: 'Remove db-01' })).toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Close dialog' }));

    await fireEvent.click(screen.getByRole('button', { name: 'Assistant' }));
    dialog = await screen.findByRole('dialog', { name: 'Assistant' });
    expect(within(dialog).getByLabelText<HTMLTextAreaElement>(/^Selected text/).value).toBe('');
  });
});
