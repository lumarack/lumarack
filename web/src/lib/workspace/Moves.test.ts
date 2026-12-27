import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import { chooseItem, inlineStyles } from '../menu.test-util';
import Workspace from './Workspace.svelte';

const replaceState = vi.hoisted(() => vi.fn());
vi.mock('$app/navigation', () => ({ replaceState }));

const ws = '/api/workspaces/w1';
const folders: Reply = {
  status: 200,
  body: {
    folders: [
      { id: 'f1', parentId: null, name: 'Frankfurt', sortOrder: 0 },
      { id: 'f2', parentId: null, name: 'Paris', sortOrder: 0 },
      { id: 'f3', parentId: 'f1', name: 'DC1', sortOrder: 0 },
    ],
  },
};
const host = (id: string, name: string, folderId: string | null, env: string | null) => ({
  id,
  folderId,
  name,
  environment: { value: env, source: env ? 'folder' : 'default' },
});
const hosts = (...list: unknown[]): Reply => ({ status: 200, body: { hosts: list, next: null } });

const unset = { value: null, source: 'default' };
const profile = (value: string | null, name: string | null, folderId?: string) =>
  value ? { value, source: 'folder', folderId, path: ['x'], name } : { ...unset, name: null };
function settings(env: string | null, bmc: string | null, bmcName: string | null, folderId = 'f1'): Reply {
  return {
    status: 200,
    body: {
      settings: {},
      resolved: {
        environment: env ? { value: env, source: 'folder', folderId, path: ['x'] } : unset,
        ssh_credential_profile: profile(null, null),
        bmc_credential_profile: profile(bmc, bmcName, folderId),
        jump_host: unset,
        ssh_user: unset,
        ssh_port: unset,
        terminal_font_size: unset,
        host_stats: unset,
        shell_prompt: unset,
        bmc_actions: unset,
        default_tags: unset,
      },
    },
  };
}

// db-03 is a staging host in Frankfurt with the DC1 BMC profile; Paris is
// prod with the DC2 profile; DC1 inherits Frankfurt's settings.
const frankfurt = settings('staging', 'p1', 'DC1 iDRAC root');
const paris = settings('prod', 'p2', 'DC2 iDRAC root', 'f2');
const parisEnvOnly = settings('prod', 'p1', 'DC1 iDRAC root', 'f2');

function routes(role: string, extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/workspaces': { status: 200, body: { workspaces: [{ id: 'w1', name: 'Client A', role }] } },
    [`GET ${ws}/folders`]: folders,
    [`GET ${ws}/smart-folders`]: { status: 200, body: { smartFolders: [] } },
    [`GET ${ws}/hosts?folder=f1&limit=500`]: hosts(host('h3', 'db-03', 'f1', 'staging')),
    [`GET ${ws}/hosts?folder=f2&limit=500`]: hosts(),
    [`GET ${ws}/hosts?folder=f3&limit=500`]: hosts(),
    [`GET ${ws}/hosts?unfiled=true&limit=500`]: hosts(),
    [`GET ${ws}/hosts/h3/settings`]: frankfurt,
    [`GET ${ws}/folders/f1/settings`]: frankfurt,
    [`GET ${ws}/folders/f2/settings`]: paris,
    [`GET ${ws}/folders/f3/settings`]: frankfurt,
    ...extra,
  });
}

const item = (name: string | RegExp) => screen.getByRole('treeitem', { name });

async function openFrankfurt() {
  render(Workspace, { context: apiContext(new Api(() => {})) });
  await screen.findByRole('treeitem', { name: 'Unfiled' });
  await fireEvent.click(item('Frankfurt'));
  return screen.findByRole('treeitem', { name: /db-03/ });
}

const transfer = () => ({ setData: vi.fn(), effectAllowed: '', dropEffect: '' });

async function drag(from: HTMLElement, onto: HTMLElement) {
  const dataTransfer = transfer();
  await fireEvent.dragStart(from, { dataTransfer });
  const allowed = await fireEvent.dragOver(onto, { dataTransfer });
  await fireEvent.drop(onto, { dataTransfer });
  await fireEvent.dragEnd(from, { dataTransfer });
  // fireEvent answers false when the handler called preventDefault, which allows the drop.
  return !allowed;
}

beforeEach(() => history.replaceState(null, '', '/'));
afterEach(() => vi.unstubAllGlobals());

describe('moves', () => {
  it('tells an operator that a move changing the BMC profile needs an admin, and sends nothing', async () => {
    const server = routes('operator');
    const db = await openFrankfurt();
    expect(await drag(db, item('Paris'))).toBe(true);
    const dialog = await screen.findByRole('dialog', { name: 'Move db-03 to Paris?' });
    const list = within(dialog).getByRole('list');
    expect(list).toHaveTextContent('environment staging → prod');
    expect(list).toHaveTextContent('BMC credential profile DC1 iDRAC root → DC2 iDRAC root');
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Only workspace admins can make this move');
    expect(within(dialog).queryByRole('button', { name: /^Move/ })).not.toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(server.writes()).toEqual([]);
    expect(item(/db-03/)).toHaveAttribute('aria-level', '2');
  });

  it('lets an admin make the same move after the dialog', async () => {
    const server = routes('admin', {
      [`POST ${ws}/hosts/h3/move`]: { status: 200, body: { id: 'h3', folderId: 'f2', name: 'db-03', notes: '' } },
      [`GET ${ws}/hosts?folder=f1&limit=500`]: [hosts(host('h3', 'db-03', 'f1', 'staging')), hosts()],
      [`GET ${ws}/hosts?folder=f2&limit=500`]: hosts(host('h3', 'db-03', 'f2', 'prod')),
    });
    const db = await openFrankfurt();
    await drag(db, item('Paris'));
    const dialog = await screen.findByRole('dialog', { name: 'Move db-03 to Paris?' });
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Move db-03' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([`POST ${ws}/hosts/h3/move`]);
    expect(server.bodyOf('POST', `${ws}/hosts/h3/move`)).toEqual({ folderId: 'f2' });
    const moved = await screen.findByRole('treeitem', { name: /db-03/, selected: true });
    expect(within(moved).getByText('prod')).toBeInTheDocument();
    expect(screen.getAllByRole('treeitem', { name: /db-03/ })).toHaveLength(1);
  });

  it('reads the settings again on Move and shows a changed preview instead of moving', async () => {
    // Paris gains the DC2 profile after the preview was read.
    const server = routes('admin', {
      [`GET ${ws}/folders/f2/settings`]: [parisEnvOnly, paris],
      [`POST ${ws}/hosts/h3/move`]: { status: 200, body: { id: 'h3', folderId: 'f2', name: 'db-03', notes: '' } },
    });
    const db = await openFrankfurt();
    await drag(db, item('Paris'));
    let dialog = await screen.findByRole('dialog', { name: 'Move db-03 to Paris?' });
    expect(within(dialog).getByRole('list')).not.toHaveTextContent('BMC credential profile');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Move db-03' }));
    dialog = await screen.findByRole('dialog', { name: 'Move db-03 to Paris?' });
    await waitFor(() => expect(within(dialog).getByRole('alert')).toHaveTextContent('The settings changed'));
    expect(within(dialog).getByRole('list')).toHaveTextContent('BMC credential profile DC1 iDRAC root → DC2 iDRAC root');
    expect(server.writes()).toEqual([]);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Move db-03' }));
    await waitFor(() => expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([`POST ${ws}/hosts/h3/move`]));
  });

  it('moves by keyboard with Ctrl+Shift+M, a folder picker and the same preview', async () => {
    const server = routes('operator', { [`GET ${ws}/folders/f2/settings`]: parisEnvOnly });
    const db = await openFrankfurt();
    db.focus();
    await fireEvent.keyDown(db, { key: 'M', ctrlKey: true, shiftKey: true });
    const picker = screen.getByRole('dialog', { name: 'Move host db-03' });
    const select = within(picker).getByLabelText('Move to');
    const choices = within(select).getAllByRole('option').map((o) => o.textContent);
    // Its own folder is not offered.
    expect(choices).toEqual(['Unfiled (no folder)', 'Frankfurt / DC1', 'Paris']);
    await fireEvent.change(select, { target: { value: 'f2' } });
    await fireEvent.click(within(picker).getByRole('button', { name: 'Next' }));
    const dialog = await screen.findByRole('dialog', { name: 'Move db-03 to Paris?' });
    expect(within(dialog).getAllByRole('listitem').map((li) => li.textContent)).toEqual(['environment staging → prod']);
    // An environment change alone does not need an admin.
    expect(within(dialog).getByRole('button', { name: 'Move db-03' })).toBeInTheDocument();
    expect(server.writes()).toEqual([]);
  });

  it('opens the same picker from the row menu', async () => {
    routes('operator');
    await openFrankfurt();
    await chooseItem('Actions for db-03', 'Move to…');
    expect(screen.getByRole('dialog', { name: 'Move host db-03' })).toBeInTheDocument();
  });

  it('sends a move that changes nothing at once', async () => {
    const server = routes('operator', {
      [`POST ${ws}/hosts/h3/move`]: { status: 200, body: { id: 'h3', folderId: 'f3', name: 'db-03', notes: '' } },
    });
    const db = await openFrankfurt();
    await drag(db, item('DC1'));
    await waitFor(() => expect(server.writes()).toHaveLength(1));
    expect(server.bodyOf('POST', `${ws}/hosts/h3/move`)).toEqual({ folderId: 'f3' });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('shows a refused move next to the tree and leaves the tree as it was', async () => {
    const message = 'Only workspace admins can change which credential profile a host uses.';
    const server = routes('operator', {
      [`POST ${ws}/hosts/h3/move`]: { status: 403, body: { error: message } },
    });
    const db = await openFrankfurt();
    // The preview saw no change (DC1 inherits Frankfurt); the server refuses anyway (a race).
    await drag(db, item('DC1'));
    const nav = screen.getByRole('navigation', { name: 'Organization' });
    expect(await within(nav).findByRole('alert')).toHaveTextContent(message);
    expect(server.writes()).toHaveLength(1);
    expect(item(/db-03/)).toHaveAttribute('aria-level', '2');
    expect(item('DC1')).toHaveAttribute('aria-expanded', 'false');
  });

  it('refuses to drop a folder onto itself or a subfolder, before any request', async () => {
    const server = routes('admin');
    await openFrankfurt();
    const before = server.calls.length;
    expect(await drag(item('Frankfurt'), item('DC1'))).toBe(false);
    expect(await drag(item('Frankfurt'), item('Frankfurt'))).toBe(false);
    // A host cannot drop onto its own folder, nor a folder onto Unfiled.
    expect(await drag(item(/db-03/), item('Frankfurt'))).toBe(false);
    expect(await drag(item('Paris'), item('Unfiled'))).toBe(false);
    expect(server.calls.length).toBe(before);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('moves a folder to the top level by dropping it on the tree', async () => {
    const server = routes('operator', {
      [`GET ${ws}/folders/f3/settings`]: settings(null, null, null),
      [`GET ${ws}/bmc-actions`]: { status: 200, body: { on: false } },
      [`POST ${ws}/folders/f3/move`]: { status: 200, body: { id: 'f3', parentId: null, name: 'DC1', sortOrder: 0 } },
    });
    await openFrankfurt();
    expect(await drag(item('DC1'), screen.getByRole('tree'))).toBe(true);
    await waitFor(() => expect(server.writes()).toHaveLength(1));
    expect(server.bodyOf('POST', `${ws}/folders/f3/move`)).toEqual({ parentId: null });
  });

  it('gives a viewer no drag and no keyboard move', async () => {
    const server = routes('viewer');
    const db = await openFrankfurt();
    expect(db).not.toHaveAttribute('draggable');
    db.focus();
    await fireEvent.keyDown(db, { key: 'M', ctrlKey: true, shiftKey: true });
    expect(await drag(db, item('Paris'))).toBe(false);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(server.writes()).toEqual([]);
  });

  it('says when the preview cannot be read and leaves the decision to the server', async () => {
    const server = routes('operator', {
      [`GET ${ws}/folders/f2/settings`]: { status: 500, body: { error: 'Something went wrong.' } },
      [`POST ${ws}/hosts/h3/move`]: { status: 403, body: { error: 'Only workspace admins can change which credential profile a host uses.' } },
    });
    const db = await openFrankfurt();
    await drag(db, item('Paris'));
    const dialog = await screen.findByRole('dialog', { name: 'Move db-03 to Paris?' });
    const alert = within(dialog).getByRole('alert');
    expect(alert).toHaveTextContent('Could not check what this move changes: Something went wrong.');
    expect(alert).toHaveTextContent('may change the environment, the credential profiles');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Move db-03 anyway' }));
    const nav = screen.getByRole('navigation', { name: 'Organization' });
    expect(await within(nav).findByRole('alert')).toHaveTextContent('Only workspace admins');
    expect(server.writes()).toHaveLength(1);
  });

  it('sets no inline style in the move dialog', async () => {
    routes('operator');
    const db = await openFrankfurt();
    await drag(db, item('Paris'));
    await screen.findByRole('dialog');
    expect(inlineStyles(document.body)).toEqual([]);
  });
});
