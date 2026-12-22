import { fireEvent, screen, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { detailPane, hostRow, listed, openUnfiled, press, specs, start, ws } from './connect.test-util';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
vi.mock('../terminal/xterm', () => ({ createTerminal: vi.fn() }));

afterEach(() => vi.unstubAllGlobals());

const reply = (favorites: object[], recent: object[] = []) => ({ status: 200, body: { favorites, recent } });
const db = listed(specs[0]);
const done = { status: 204 };

describe('favourites and recent', () => {
  it('lists them first in the tree, hidden when empty, and collapsible', async () => {
    await start({ more: { [`GET ${ws}/favorites`]: reply([db]) } });
    const fav = await screen.findByRole('treeitem', { name: 'Favourites' });
    expect(fav).toHaveAttribute('aria-expanded', 'true');
    expect(screen.queryByRole('treeitem', { name: 'Recent' })).not.toBeInTheDocument();
    expect(screen.getAllByRole('treeitem')[0]).toBe(fav);
    expect(hostRow('db-01')).toHaveAttribute('aria-level', '2');
    await press(fav, 'ArrowLeft');
    expect(screen.queryByRole('treeitem', { name: /^db-01/ })).not.toBeInTheDocument();
  });

  it('stars from the host menu and unstars from the detail panel', async () => {
    const { server } = await start({
      more: {
        [`GET ${ws}/favorites`]: [reply([]), reply([db]), reply([])],
        [`PUT ${ws}/favorites/h1`]: done,
        [`DELETE ${ws}/favorites/h1`]: done,
      },
    });
    await openUnfiled();
    await press(hostRow('db-01'), 'F10', { shiftKey: true });
    await fireEvent.click(within(screen.getByRole('menu', { name: 'Actions for db-01' })).getByRole('menuitem', { name: 'Add to favourites' }));
    await screen.findByRole('treeitem', { name: 'Favourites' });
    await fireEvent.click(screen.getAllByRole('treeitem', { name: /^db-01/ })[0]);
    await fireEvent.click(await within(detailPane()).findByRole('button', { name: 'Remove from favourites' }));
    await vi.waitFor(() => expect(screen.queryByRole('treeitem', { name: 'Favourites' })).not.toBeInTheDocument());
    expect(server.writes().map((c) => `${c.method} ${c.path}`).filter((c) => !c.endsWith('/recent'))).toEqual([`PUT ${ws}/favorites/h1`, `DELETE ${ws}/favorites/h1`]);
  });

  it('records a host as recent when its terminal is opened', async () => {
    const { server } = await start({ more: { [`GET ${ws}/favorites`]: [reply([]), reply([], [db])], [`POST ${ws}/recent`]: done } });
    await openUnfiled();
    await press(hostRow('db-01'), 'Enter');
    await screen.findByRole('treeitem', { name: 'Recent' });
    expect(server.bodyOf('POST', `${ws}/recent`)).toEqual({ hostId: 'h1' });
  });
});
