// The left pane: Add and Tools, a row's menu and the menu's keyboard, the
// find field and the separator that sets the pane's width.
import { fireEvent, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { inlineStyles, itemNames, openMenu } from '../menu.test-util';
import { defaultPaneWidth, maxPaneWidth, minPaneWidth } from '../shell';
import { FakeSocket, stubSockets } from '../terminal/fake-socket.test-util';
import { detailPane, hostRow, item, listed, menu, openUnfiled, press, settle, specs, start, stubOpen, ws, type Options } from './connect.test-util';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
vi.mock('../terminal/xterm', () => ({
  webglSupported: () => true,
  createXterm: async () => ({
    write() {},
    onData() {},
    onBinary() {},
    setOptions() {},
    onBell() {},
    selection: () => '',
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

async function ready(options: Options = {}) {
  const started = await start(options);
  await openUnfiled();
  return started;
}

const names = async (button: string) => {
  const list = itemNames(await openMenu(button));
  await fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
  return list;
};
const focused = () => document.activeElement!.textContent!.trim();
const key = (k: string) => fireEvent.keyDown(document.activeElement!, { key: k });

describe('Add and Tools', () => {
  it('offer an operator new things and the export', async () => {
    await ready();
    expect(await names('Add')).toEqual(['New host', 'New folder', 'Import hosts…']);
    expect(await names('Tools')).toEqual(['Export workspace…']);
  });

  it('offer Run command and Runbooks with the grant, and the serial console on desktop only', async () => {
    await ready({ runFleet: true, desktop: true });
    expect(await names('Tools')).toEqual(['Run command…', 'Runbooks', 'Serial console…', 'Export workspace…']);
  });

  it('offer a viewer only the export', async () => {
    await ready({ role: 'viewer', desktop: true });
    expect(screen.queryByRole('button', { name: 'Add' })).toBeNull();
    expect(await names('Tools')).toEqual(['Export workspace…']);
  });
});

describe('row menu', () => {
  it('lists a host’s connections and changes to an operator', async () => {
    await ready({ runFleet: true });
    expect(await names('Actions for both-01')).toEqual(['Open terminal', 'Open files', 'Open host page', 'Server tools…', 'Open BMC panel', 'Add to favourites', 'Run command…', 'Rename…', 'Edit endpoints…', 'SSH settings…', 'Duplicate', 'Move to…', 'Select for editing', 'Delete…']);
    expect(await names('Actions for none-01')).toEqual(['Open host page', 'Add to favourites', 'Run command…', 'Rename…', 'Edit endpoints…', 'SSH settings…', 'Duplicate', 'Move to…', 'Select for editing', 'Delete…']);
  });

  it('offers the open terminal first once there is one', async () => {
    await ready();
    await fireEvent.click(hostRow('db-01'));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    expect((await names('Actions for db-01')).slice(0, 2)).toEqual(['Show open terminal', 'Open new terminal']);
  });

  it('lists a folder’s actions, and only Hardware status for Unfiled', async () => {
    await ready({ runFleet: true });
    expect(await names('Actions for Frankfurt')).toEqual(['New host here', 'New folder here', 'Hardware status', 'Run command…', 'Rename…', 'Move to…', 'Delete…']);
    expect(await names('Actions for Unfiled')).toEqual(['Hardware status']);
  });

  it('gives a viewer only the favourites toggle on a host and only Hardware status on a folder', async () => {
    await ready({ role: 'viewer' });
    expect(await names('Actions for db-01')).toEqual(['Add to favourites']);
    expect(await names('Actions for Frankfurt')).toEqual(['Hardware status']);
  });

  it('opens by right click, Shift+F10 and the context menu key', async () => {
    await ready();
    for (const open of [
      () => fireEvent.contextMenu(hostRow('db-01'), { clientX: 10, clientY: 20 }),
      () => press(hostRow('db-01'), 'F10', { shiftKey: true }),
      () => press(hostRow('db-01'), 'ContextMenu'),
    ]) {
      await open();
      expect(menu('Actions for db-01')).toBeInTheDocument();
      await key('Escape');
      expect(screen.queryByRole('menu')).toBeNull();
      expect(document.activeElement).toBe(hostRow('db-01'));
    }
    expect(FakeSocket.all).toHaveLength(0);
  });

  it('starts a new folder in the folder it was opened on', async () => {
    await ready();
    const m = await openMenu('Actions for Frankfurt');
    await fireEvent.click(within(m).getByRole('menuitem', { name: 'New folder here' }));
    expect(screen.getByRole('dialog', { name: 'New folder in Frankfurt' })).toBeInTheDocument();
  });
});

describe('menu keyboard', () => {
  it('moves with arrows, Home, End and letters, and Escape returns focus', async () => {
    await ready();
    await press(hostRow('db-01'), 'F10', { shiftKey: true });
    expect(focused()).toBe('Open terminal');
    await key('ArrowDown');
    expect(focused()).toBe('Open files');
    await key('ArrowUp');
    await key('ArrowUp');
    expect(focused()).toBe('Delete…');
    await key('ArrowDown');
    expect(focused()).toBe('Open terminal');
    await key('End');
    expect(focused()).toBe('Delete…');
    await key('Home');
    expect(focused()).toBe('Open terminal');
    await key('r');
    expect(focused()).toBe('Rename…');
    await key('Escape');
    expect(screen.queryByRole('menu')).toBeNull();
    expect(document.activeElement).toBe(hostRow('db-01'));
  });

  it('closes on Tab and on a press outside', async () => {
    await ready();
    await press(hostRow('db-01'), 'F10', { shiftKey: true });
    await key('Tab');
    expect(screen.queryByRole('menu')).toBeNull();
    await press(hostRow('db-01'), 'F10', { shiftKey: true });
    await fireEvent.pointerDown(document.body);
    expect(screen.queryByRole('menu')).toBeNull();
  });

  it('opens from its button with ArrowDown, toggles on click, and gives focus back after a dialog', async () => {
    await ready();
    const add = screen.getByRole('button', { name: 'Add' });
    expect(add).toHaveAttribute('aria-expanded', 'false');
    await press(add, 'ArrowDown');
    expect(add).toHaveAttribute('aria-expanded', 'true');
    expect(focused()).toBe('New host');
    await fireEvent.click(add);
    expect(screen.queryByRole('menu')).toBeNull();
    await fireEvent.click(add);
    await fireEvent.click(within(menu('Add')).getByRole('menuitem', { name: 'New folder' }));
    await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
    expect(document.activeElement).toBe(add);
  });
});

describe('find a host', () => {
  const found = { status: 200, body: { hosts: [listed(specs[0])], next: null } };
  const search = `POST ${ws}/hosts/filter?limit=20`;
  const field = () => screen.getByRole('searchbox', { name: 'Find a host' });
  const type = (value: string) => fireEvent.input(field(), { target: { value } });
  const matches = () => screen.findByRole('list', { name: 'Matching hosts' });
  const match = async () => within(await matches()).findByRole('button', { name: /db-01/ });

  it('shows matches in place of the tree, and Escape brings the tree back', async () => {
    const { server } = await ready({ more: { [search]: found } });
    await type('db');
    const button = await match();
    expect(within(button).getByText('lab')).toBeInTheDocument();
    expect(within(button).getByText('Unfiled')).toBeInTheDocument();
    expect(screen.getByText('1 match.')).toBeInTheDocument();
    expect(screen.queryByRole('tree')).toBeNull();
    expect(server.bodyOf('POST', `${ws}/hosts/filter?limit=20`)).toEqual({ filter: { all: [{ field: 'text', op: 'contains', value: 'db' }] } });
    await press(field(), 'ArrowDown');
    expect(document.activeElement).toBe(button);
    await key('ArrowUp');
    expect(document.activeElement).toBe(field());
    await key('Escape');
    expect(field()).toHaveValue('');
    expect(screen.getByRole('tree')).toBeInTheDocument();
    expect(hostRow('db-01')).toBeInTheDocument();
  });

  it('opens a match like a click in the tree, once', async () => {
    await ready({ more: { [search]: found } });
    await type('db');
    const button = await match();
    await fireEvent.click(button, { detail: 2 });
    await settle();
    expect(FakeSocket.all).toHaveLength(0);
    await fireEvent.click(button, { detail: 1 });
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    expect(FakeSocket.all[0].url).toContain('/hosts/h1/endpoints/e1/terminal');
  });

  it('selects a match on Space without opening it', async () => {
    await ready({ more: { [search]: found } });
    await type('db');
    const button = await match();
    button.focus();
    // Not allowed to reach the button, which would click itself.
    expect(await fireEvent.keyDown(button, { key: ' ' })).toBe(false);
    expect(await fireEvent.keyUp(button, { key: ' ' })).toBe(false);
    await settle();
    expect(FakeSocket.all).toHaveLength(0);
    expect(within(detailPane()).getByRole('heading', { name: 'db-01' })).toBeInTheDocument();
  });

  it('has the menu of the tree, by right click and by keyboard', async () => {
    await ready({ more: { [search]: found } });
    await press(hostRow('db-01'), 'F10', { shiftKey: true });
    const inTree = within(screen.getByRole('menu')).getAllByRole('menuitem').map((i) => i.textContent);
    await key('Escape');
    await type('db');
    const button = await match();
    await fireEvent.contextMenu(button, { clientX: 5, clientY: 5 });
    expect(within(screen.getByRole('menu', { name: 'Actions for db-01' })).getAllByRole('menuitem').map((i) => i.textContent)).toEqual(inTree);
    await key('Escape');
    expect(document.activeElement).toBe(button);
    await press(button, 'F10', { shiftKey: true });
    await fireEvent.click(within(screen.getByRole('menu')).getByRole('menuitem', { name: 'Open terminal' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    expect(FakeSocket.all[0].url).toContain('/hosts/h1/endpoints/e1/terminal');
  });

  it('only selects a match for a viewer, and says when nothing matches', async () => {
    await ready({ role: 'viewer', more: { [search]: [found, { status: 200, body: { hosts: [], next: null } }] } });
    await type('db');
    await fireEvent.click(await match());
    await settle();
    expect(FakeSocket.all).toHaveLength(0);
    await type('zzz');
    expect(await screen.findByText('No hosts match.')).toBeInTheDocument();
  });
});

describe('pane width', () => {
  const separator = () => screen.getByRole('separator', { name: 'Resize the organization pane' });
  const width = (c: HTMLElement) => c.querySelector<HTMLElement>('main')!.style.getPropertyValue('--tree-user');
  const stored = () => localStorage.getItem('lumarack-pane-width');
  const initial = String(defaultPaneWidth);
  const wider = String(defaultPaneWidth + 16);
  const min = String(minPaneWidth);
  const max = String(maxPaneWidth);

  it('moves with arrows, Home and End, within its bounds, and is remembered', async () => {
    const { container } = await start();
    expect(width(container)).toBe(initial);
    for (const [k, w] of [['ArrowRight', wider], ['ArrowLeft', initial], ['Home', min], ['ArrowLeft', min], ['End', max], ['ArrowRight', max]]) {
      await press(separator(), k);
      expect(width(container)).toBe(w);
      expect(stored()).toBe(w);
      expect(separator()).toHaveAttribute('aria-valuenow', w);
    }
    await press(separator(), 'ArrowLeft', { altKey: true });
    expect(width(container)).toBe(max);
    await fireEvent.dblClick(separator());
    expect(width(container)).toBe(initial);
    expect(inlineStyles(container)).toEqual([]);
  });

  it.each([
    ['300', '300'],
    ['9999', String(maxPaneWidth)],
    ['1', String(minPaneWidth)],
    ['abc', String(defaultPaneWidth)],
  ])('reads the stored width %s as %s', async (value, want) => {
    localStorage.setItem('lumarack-pane-width', value);
    const { container } = await start();
    expect(width(container)).toBe(want);
  });

  it('works when storage is blocked', async () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    const { container } = await start();
    await press(separator(), 'ArrowRight');
    expect(width(container)).toBe(String(defaultPaneWidth + 16));
    expect(item('Unfiled')).toBeInTheDocument();
  });
});
