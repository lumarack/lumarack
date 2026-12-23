import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, type Reply } from '../fake-server.test-util';
import type { Macro } from './macro';
import Macros from './Macros.svelte';
import SendDialog from './SendDialog.svelte';
import { MacroStore } from './store.svelte';
import type { SendTargets } from './targets';

const base = '/api/workspaces/w1/macros';
const ids = ['0190c0de-0000-7000-8000-000000000001', '0190c0de-0000-7000-8000-000000000002', '0190c0de-0000-7000-8000-000000000003'];

const hostileName = '<img src=x onerror=alert(1)>';
const hostileBody = `echo "<script>alert('x')</script>" {{svc}}`;

function wire(m: Partial<Macro> & { id: string }) {
  return {
    scope: 'personal',
    name: 'n',
    body: 'uptime',
    params: [],
    shortcut: '',
    revision: 1,
    updatedBy: 'u1',
    updatedByName: 'ann',
    updatedAt: '2026-12-01T10:00:00Z',
    ...m,
  };
}

const sharedRestart = wire({
  id: ids[0],
  scope: 'shared',
  name: hostileName,
  body: hostileBody,
  params: [{ name: 'svc', default: 'nginx', choices: [], description: 'The unit' }],
  revision: 2,
});
const twoLines = wire({ id: ids[1], name: 'Two lines', body: 'cd /tmp\nls -l {{dir}}', params: [{ name: 'dir', default: '', choices: ['a', 'b'], description: '' }] });
const snippet = wire({ id: ids[2], name: 'Uptime', body: 'uptime', shortcut: 'Ctrl+Alt+U' });

function routes(extra: Record<string, Reply | Reply[]> = {}, sent: Record<string, number> = {}) {
  return fakeServer({
    'GET /api/session': { status: 200, body: admin },
    [`GET ${base}`]: { status: 200, body: { macros: [sharedRestart, twoLines, snippet, { ...snippet, id: 'bad', body: 'x\x1b' }] } },
    [`GET ${base}-prefs`]: { status: 200, body: { sent, shortcuts: {}, pinned: [] } },
    [`PUT ${base}-prefs`]: { status: 204 },
    ...extra,
  });
}

async function store() {
  const api = new Api(() => {});
  await api.session();
  const s = new MacroStore(api, 'w1');
  await s.load();
  return { api, s };
}

function paneTarget(bracketed = false) {
  const mode = { bracketed };
  // As the pane does: several lines need bracketed paste, read at insert time, or a confirmation.
  const insert = vi.fn((text: string, _run: boolean, linesConfirmed = false) =>
    text.includes('\n') && !mode.bracketed && !linesConfirmed ? ('not_bracketed' as const) : ('sent' as const),
  );
  return { insert, mode, target: { hostName: 'db-01', environment: 'prod' as const, live: false, bracketedPaste: () => mode.bracketed, insert } };
}

afterEach(() => vi.unstubAllGlobals());

describe('macros panel', () => {
  it('renders hostile names and bodies as literal text', async () => {
    routes();
    const { api, s } = await store();
    expect(s.macros.map((m) => m.id)).toEqual(ids); // the malformed one is dropped
    render(Macros, { props: { store: s, canPersonal: true, canShared: false, onSend: () => {}, onClose: () => {} }, context: apiContext(api) });
    expect(screen.getByText(hostileName)).toBeInTheDocument();
    expect(screen.getByText(hostileBody)).toBeInTheDocument();
    expect(document.querySelector('img, script')).toBeNull();
    // An operator writes personal macros only.
    expect(screen.getByRole('button', { name: 'New personal macro' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'New shared macro' })).not.toBeInTheDocument();
    const shared = within(screen.getByRole('region', { name: 'Shared in this workspace' }));
    expect(shared.queryByRole('button', { name: 'Delete' })).not.toBeInTheDocument();
    expect(shared.getByRole('button', { name: 'Shortcut' })).toBeInTheDocument();
  });

  it('creates a personal macro with its parameters and warns about secrets', async () => {
    const created = wire({ id: '0190c0de-0000-7000-8000-000000000009', name: 'Ping', body: 'ping -c 1 {{host}}', params: [{ name: 'host', default: '', choices: [], description: '' }] });
    const server = routes({ [`POST ${base}/personal`]: { status: 201, body: created } });
    const { api, s } = await store();
    render(Macros, { props: { store: s, canPersonal: true, canShared: true, onSend: () => {}, onClose: () => {} }, context: apiContext(api) });
    await fireEvent.click(screen.getByRole('button', { name: 'New personal macro' }));
    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Ping' } });
    await fireEvent.input(screen.getByLabelText('Command'), { target: { value: 'mysql -pS3cret' } });
    expect(await screen.findByText(/looks like it holds a password/)).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText('Command'), { target: { value: 'ping -c 1 {{host}}' } });
    expect(await screen.findByText('host')).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(server.bodyOf('POST', `${base}/personal`)).toEqual({
        name: 'Ping',
        body: 'ping -c 1 {{host}}',
        params: [{ name: 'host', default: '', choices: [], description: '' }],
        shortcut: '',
      }),
    );
    expect(await screen.findByText('Saved Ping.')).toBeInTheDocument();
  });
});

describe('send dialog', () => {
  it('shows the final text, refuses control characters in values, and inserts into the pane', async () => {
    routes();
    const { api, s } = await store();
    const { insert, target } = paneTarget();
    const onClose = vi.fn();
    const m = s.byId(ids[2])!;
    const one = { ...m, body: 'systemctl status {{svc}}', params: [{ name: 'svc', default: 'nginx', choices: [], description: '' }], scope: 'personal' as const };
    render(SendDialog, { props: { store: s, macro: one, targets: { pane: target, group: null, run: null, openTerminals: 1 }, onClose }, context: apiContext(api) });
    expect(screen.getByLabelText('Final text')).toHaveTextContent('systemctl status nginx');
    await fireEvent.input(screen.getByLabelText('svc'), { target: { value: 'ssh\x1b[2J' } });
    expect(await screen.findByText(/control or invisible/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Run' })).toBeDisabled();
    await fireEvent.input(screen.getByLabelText('svc'), { target: { value: 'sshd; reboot' } });
    expect(screen.getByLabelText('Final text')).toHaveTextContent('systemctl status sshd; reboot');
    await fireEvent.click(screen.getByRole('button', { name: 'Insert' }));
    expect(insert).toHaveBeenCalledWith('systemctl status sshd; reboot', false, false);
    expect(onClose).toHaveBeenCalled();
  });

  it('flags a changed shared macro with its diff and needs a click before any send', async () => {
    const server = routes(
      {
        [`GET ${base}/shared/${ids[0]}/revisions`]: {
          status: 200,
          body: { revisions: [{ revision: 1, name: 'r', body: 'echo old {{svc}}', params: [{ name: 'svc', default: '', choices: [], description: '' }], updatedByName: 'bob', updatedAt: '2026-11-01T00:00:00Z' }] },
        },
      },
      { [ids[0]]: 1 },
    );
    const { api, s } = await store();
    const { insert, target } = paneTarget();
    render(SendDialog, { props: { store: s, macro: s.byId(ids[0])!, targets: { pane: target, group: null, run: null, openTerminals: 1 }, onClose: () => {} }, context: apiContext(api) });
    expect(screen.getByText('This shared macro changed since you last sent it.')).toBeInTheDocument();
    expect(screen.getByText(/changed by ann/)).toBeInTheDocument();
    const diff = await screen.findByLabelText('Changes since revision 1');
    expect(diff).toHaveTextContent('- echo old {{svc}}');
    expect(diff).toHaveTextContent(`+ ${hostileBody}`);
    expect(document.querySelector('script, img')).toBeNull();
    expect(screen.getByRole('button', { name: 'Run' })).toBeDisabled();
    await fireEvent.click(screen.getByRole('checkbox', { name: 'I have read this macro as it is now.' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Run' }));
    expect(insert).toHaveBeenCalledWith(`echo "<script>alert('x')</script>" nginx`, true, false);
    await waitFor(() => expect(server.bodyOf('PUT', `${base}-prefs`)).toEqual({ sent: { [ids[0]]: 2 }, shortcuts: {}, pinned: [] }));
  });

  it('asks before several lines run one by one, and offers Insert only with bracketed paste', async () => {
    routes();
    const { api, s } = await store();
    const plain = paneTarget(false);
    const r = render(SendDialog, { props: { store: s, macro: s.byId(ids[1])!, targets: { pane: plain.target, group: null, run: null, openTerminals: 1 }, onClose: () => {} }, context: apiContext(api) });
    expect(screen.queryByRole('button', { name: 'Insert' })).not.toBeInTheDocument();
    const run = screen.getByRole('button', { name: 'Run 2 lines' });
    expect(run).toBeDisabled();
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Run these 2 lines one after another.' }));
    await fireEvent.click(run);
    expect(plain.insert).toHaveBeenCalledWith('cd /tmp\nls -l a', true, true);
    r.unmount();

    const bracketed = paneTarget(true);
    render(SendDialog, { props: { store: s, macro: s.byId(ids[1])!, targets: { pane: bracketed.target, group: null, run: null, openTerminals: 1 }, onClose: () => {} }, context: apiContext(api) });
    await fireEvent.change(screen.getByLabelText('dir'), { target: { value: 'b' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Insert' }));
    expect(bracketed.insert).toHaveBeenCalledWith('cd /tmp\nls -l b', false, false);
  });

  it('falls back to the confirmation when bracketed paste went off while the dialog was open (review L1)', async () => {
    routes();
    const { api, s } = await store();
    const p = paneTarget(true);
    render(SendDialog, { props: { store: s, macro: s.byId(ids[1])!, targets: { pane: p.target, group: null, run: null, openTerminals: 1 }, onClose: () => {} }, context: apiContext(api) });
    p.mode.bracketed = false;
    await fireEvent.click(screen.getByRole('button', { name: 'Insert' }));
    expect(p.insert).toHaveReturnedWith('not_bracketed');
    expect(await screen.findByText(/turned bracketed paste off/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Insert' })).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole('checkbox', { name: 'Run these 2 lines one after another.' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Run 2 lines' }));
    expect(p.insert).toHaveLastReturnedWith('sent');
  });

  it('sends each line to the group with the macro, and hands the text to Run command', async () => {
    routes();
    const { api, s } = await store();
    const send = vi.fn(async () => ({ ok: true as const, status: 200, data: { members: [] } }));
    const run = vi.fn();
    const targets: SendTargets = { pane: null, group: { joined: 2, hasProd: true, send }, run, openTerminals: 3 };
    const r = render(SendDialog, { props: { store: s, macro: s.byId(ids[1])!, targets, onClose: () => {} }, context: apiContext(api) });
    await fireEvent.click(screen.getByRole('button', { name: 'Send to 2 terminals' }));
    await waitFor(() => expect(send).toHaveBeenCalledTimes(2));
    expect(send).toHaveBeenNthCalledWith(1, 'cd /tmp', { id: ids[1], revision: 1 }, false);
    expect(send).toHaveBeenNthCalledWith(2, 'ls -l a', { id: ids[1], revision: 1 }, false);
    r.unmount();

    render(SendDialog, { props: { store: s, macro: s.byId(ids[1])!, targets, onClose: () => {} }, context: apiContext(api) });
    await fireEvent.click(screen.getByRole('radio', { name: 'Run command' }));
    expect(screen.getByText(/3 open terminals stay connected/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Open in Run command' }));
    expect(run).toHaveBeenCalledWith('cd /tmp\nls -l a', { id: ids[1], revision: 1 });
  });
});

describe('a command from the assistant', () => {
  it('opens in the editor to be reviewed, and saves only on Save', async () => {
    const server = routes({ [`POST ${base}/personal`]: { status: 201, body: wire({ id: '0190c0de-0000-7000-8000-000000000009', name: 'Disk use', body: 'df -h' }) } });
    const { api, s } = await store();
    render(Macros, { context: apiContext(api), props: { store: s, canPersonal: true, canShared: false, onSend: () => {}, onClose: () => {}, prefill: 'df -h' } });
    expect(screen.getByLabelText<HTMLTextAreaElement>('Command').value).toBe('df -h');
    expect(screen.getByText(/came from the assistant/)).toBeInTheDocument();
    expect(server.writes()).toEqual([]);
    await fireEvent.input(screen.getByLabelText('Name'), { target: { value: 'Disk use' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(server.bodyOf('POST', `${base}/personal`)).toMatchObject({ name: 'Disk use', body: 'df -h' }));
  });
});
