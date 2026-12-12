import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { admin, fakeServer, type Reply } from '../fake-server.test-util';
import { builtinRules } from './highlight';
import { HighlightRules } from './highlight-rules.svelte';
import HighlightDialog from './HighlightDialog.svelte';

const path = '/api/prefs/highlight-rules';
const hostile = '<img src=x onerror=alert(1)>';

function routes(get: Reply, extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/session': { status: 200, body: admin },
    [`GET ${path}`]: get,
    [`PUT ${path}`]: { status: 204 },
    [`DELETE ${path}`]: { status: 204 },
    ...extra,
  });
}

async function store() {
  const api = new Api(() => {});
  await api.session();
  return new HighlightRules(api);
}

afterEach(() => vi.unstubAllGlobals());

describe('highlight rules', () => {
  it('uses the built-in rules until the user saves a list', async () => {
    routes({ status: 200, body: { saved: false, rules: [] } });
    const s = await store();
    await s.load();
    expect(s.saved).toBe(false);
    expect(s.rules).toEqual(builtinRules);
  });

  it('reads a saved list once, dropping rules that break the bounds, and forgets it on sign-out', async () => {
    const server = routes({
      status: 200,
      body: { saved: true, rules: [{ term: 'oops', color: 'info', wholeWord: false, caseSensitive: true, enabled: true }, { term: 'x', color: 'red' }] },
    });
    const s = await store();
    await Promise.all([s.load(), s.load()]);
    expect(s.rules).toEqual([{ term: 'oops', color: 'info', wholeWord: false, caseSensitive: true, enabled: true }]);
    expect(server.calls.filter((c) => c.path === path)).toHaveLength(1);
    s.forget();
    expect(s.rules).toEqual(builtinRules);
    expect(s.saved).toBe(false);
  });

  it('drops a save that finishes after sign-out', async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    routes({ status: 200, body: { saved: false, rules: [] } });
    const s = await store();
    const real = globalThis.fetch;
    vi.stubGlobal('fetch', async (...args: Parameters<typeof fetch>) => {
      if ((args[1]?.method ?? 'GET') === 'PUT') await gate;
      return real(...args);
    });
    const saving = s.save([{ term: 'mine', color: 'info', wholeWord: true, caseSensitive: false, enabled: true }]);
    s.forget();
    release();
    expect(await saving).toBe('');
    expect(s.rules).toEqual(builtinRules);
    expect(s.saved).toBe(false);
  });

  it('edits, saves and restores the list; terms render only as input values', async () => {
    const server = routes({ status: 200, body: { saved: true, rules: [{ term: hostile, color: 'danger', wholeWord: false, caseSensitive: false, enabled: true }] } });
    const s = await store();
    const onClose = vi.fn();
    render(HighlightDialog, { props: { store: s, onClose } });
    await waitFor(() => expect(screen.getByLabelText('Rule 1 term')).toHaveValue(hostile));
    expect(document.querySelector('img, script')).toBeNull();

    await fireEvent.click(screen.getByRole('button', { name: 'Add rule' }));
    await fireEvent.input(screen.getByLabelText('Rule 2 term'), { target: { value: 'Kernel panic' } });
    await fireEvent.change(screen.getByLabelText('Rule 2 colour'), { target: { value: 'accent' } });
    await fireEvent.click(screen.getByLabelText('Rule 1 on'));
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(server.bodyOf('PUT', path)).toEqual({
      rules: [
        { term: hostile, color: 'danger', wholeWord: false, caseSensitive: false, enabled: false },
        { term: 'Kernel panic', color: 'accent', wholeWord: true, caseSensitive: false, enabled: true },
      ],
    });
    expect(s.rules).toHaveLength(2);
    expect(s.saved).toBe(true);
  });

  it('refuses a bad term before sending it', async () => {
    const server = routes({ status: 200, body: { saved: false, rules: [] } });
    const s = await store();
    render(HighlightDialog, { props: { store: s, onClose: () => {} } });
    await waitFor(() => expect(screen.getByLabelText('Rule 1 term')).toBeInTheDocument());
    await fireEvent.input(screen.getByLabelText('Rule 1 term'), { target: { value: ' error' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('spaces');
    expect(server.writes()).toHaveLength(0);
  });

  it('restores the built-in rules by deleting the saved list', async () => {
    const server = routes({ status: 200, body: { saved: true, rules: [] } });
    const s = await store();
    const onClose = vi.fn();
    render(HighlightDialog, { props: { store: s, onClose } });
    expect(await screen.findByText('No rules: nothing is highlighted.')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Restore built-in rules' }));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(server.writes().map((c) => c.method)).toEqual(['DELETE']);
    expect(s.rules).toEqual(builtinRules);
  });

  it('shows the server refusal', async () => {
    routes({ status: 200, body: { saved: false, rules: [] } }, { [`PUT ${path}`]: { status: 400, body: { error: 'The rules are not valid.' } } });
    const s = await store();
    render(HighlightDialog, { props: { store: s, onClose: () => {} } });
    await waitFor(() => expect(screen.getByLabelText('Rule 1 term')).toBeInTheDocument());
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The rules are not valid.');
  });
});
