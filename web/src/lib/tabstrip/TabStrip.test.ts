import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { matchTabs } from './entries';
import { isNarrow, sides } from './geometry';
import Harness from './TabStripHarness.test-util.svelte';

const scrolled = vi.fn();
beforeEach(() => {
  scrolled.mockClear();
  Element.prototype.scrollIntoView = function (this: Element) {
    scrolled(this.textContent?.trim());
  };
});
afterEach(() => {
  delete (Element.prototype as Partial<Element>).scrollIntoView;
});

const names = ['db-01', 'web-01', 'console'];
const row = () => screen.getByRole('list', { name: 'Tabs' }) as HTMLUListElement;

/** jsdom has no layout: the row is given a width. */
function size(client: number, scroll: number) {
  Object.defineProperties(row(), { clientWidth: { configurable: true, value: client }, scrollWidth: { configurable: true, value: scroll } });
}

describe('the geometry of a row of tabs', () => {
  it.each([
    [0, 300, 300, 0, false, false],
    [0, 260, 300, 40, false, false],
    [0, 100, 300, 0, false, true],
    [100, 100, 300, 0, true, true],
    [200, 100, 300, 0, true, false],
  ])('scrolled %i of %i in %i with %i spare', (left, client, scroll, spare, l, r) => {
    expect(sides(left, client, scroll, spare)).toEqual({ left: l, right: r });
  });

  it('calls a tab narrow when a name is cut below its widest, or the marks do not fit', () => {
    const fits = { shown: 100, full: 100 };
    expect(isNarrow([{ shown: 40, full: 40 }], fits, 224)).toBe(false);
    expect(isNarrow([{ shown: 20, full: 40 }], fits, 224)).toBe(true);
    expect(isNarrow([{ shown: 224, full: 400 }], fits, 224)).toBe(false);
    expect(isNarrow([], { shown: 100, full: 130 }, 224)).toBe(true);
  });

  it('finds tabs by name, detail and environment', () => {
    const entries = [
      { id: 1, label: 'db-01', environments: ['prod' as const] },
      { id: 2, label: 'COM4', detail: 'Serial', environments: [null] },
    ];
    expect(matchTabs(entries, '').map((e) => e.id)).toEqual([1, 2]);
    expect(matchTabs(entries, 'DB prod').map((e) => e.id)).toEqual([1]);
    expect(matchTabs(entries, 'serial no env').map((e) => e.id)).toEqual([2]);
    expect(matchTabs(entries, 'lab')).toEqual([]);
  });
});

describe('TabStrip', () => {
  it('shows an arrow only on the side that has more, and scrolls by it', async () => {
    render(Harness, { names, active: 0, onPick: vi.fn() });
    const arrow = (side: string) => screen.queryByRole('button', { name: `Scroll tabs ${side}` });
    expect(arrow('left')).toBeNull();
    expect(arrow('right')).toBeNull();
    size(100, 300);
    await fireEvent.scroll(row());
    expect(arrow('left')).toBeNull();
    await fireEvent.click(arrow('right')!);
    expect(row().scrollLeft).toBe(80);
    expect(arrow('left')).not.toBeNull();
    expect(arrow('right')).not.toBeNull();
    row().scrollLeft = 200;
    await fireEvent.scroll(row());
    expect(arrow('right')).toBeNull();
    // The plus button is outside the row that scrolls.
    expect(row()).not.toContainElement(screen.getByRole('button', { name: 'New tab' }));
  });

  it('moves the row with the wheel', () => {
    render(Harness, { names, active: 0, onPick: vi.fn() });
    size(100, 300);
    row().dispatchEvent(new WheelEvent('wheel', { deltaY: 30, cancelable: true }));
    expect(row().scrollLeft).toBe(30);
  });

  it('brings the active tab into sight when it changes, and when tabs open, close or move', async () => {
    const onPick = vi.fn();
    const view = render(Harness, { names, active: 0, onPick });
    await waitFor(() => expect(scrolled).toHaveBeenLastCalledWith('db-01'));
    await view.rerender({ names, active: 2, onPick });
    await waitFor(() => expect(scrolled).toHaveBeenLastCalledWith('console'));
    for (const next of [[...names, 'new'], ['web-01', 'console'], ['console', 'web-01']]) {
      scrolled.mockClear();
      await view.rerender({ names: next, active: next.indexOf('console'), onPick });
      await waitFor(() => expect(scrolled).toHaveBeenLastCalledWith('console'));
    }
  });

  it('keeps the active tab in sight when a mark makes it wider, until the user moves the row', async () => {
    render(Harness, { names, active: 2, onPick: vi.fn() });
    await waitFor(() => expect(scrolled).toHaveBeenLastCalledWith('console'));
    const mark = () => screen.getByText('console').parentElement!.append(document.createElement('i'));
    scrolled.mockClear();
    mark();
    await waitFor(() => expect(scrolled).toHaveBeenLastCalledWith('console'));
    await fireEvent.wheel(row());
    await new Promise((r) => setTimeout(r, 20));
    scrolled.mockClear();
    mark();
    await new Promise((r) => setTimeout(r, 20));
    expect(scrolled).not.toHaveBeenCalled();
  });

  it('marks the tabs short of room, never the active one by its own say', async () => {
    const view = render(Harness, { names, active: 0, onPick: vi.fn() });
    const name = screen.getByText('web-01');
    Object.defineProperties(name, { clientWidth: { value: 10 }, scrollWidth: { value: 60 } });
    await view.rerender({ names: [...names, 'new'], active: 0, onPick: vi.fn() });
    await waitFor(() => expect(name.closest('li')).toHaveAttribute('data-narrow'));
    expect(screen.getByText('db-01').closest('li')).not.toHaveAttribute('data-narrow');
  });

  it('lists every tab with a search field that the keyboard drives', async () => {
    const onPick = vi.fn();
    render(Harness, { names, active: 1, onPick });
    const opener = screen.getByRole('button', { name: 'List all tabs' });
    const open = async () => {
      opener.focus();
      await fireEvent.click(opener);
      return within(screen.getByRole('dialog', { name: 'All open tabs' }));
    };
    let list = await open();
    const field = () => list.getByRole('combobox', { name: 'Search open tabs' });
    const chosen = () => list.getByRole('option', { selected: true });
    expect(field()).toHaveFocus();
    expect(list.getAllByRole('option')).toHaveLength(3);
    expect(chosen()).toHaveTextContent('web-01');
    await fireEvent.keyDown(field(), { key: 'ArrowDown' });
    expect(chosen()).toHaveTextContent('console');
    await fireEvent.keyDown(field(), { key: 'ArrowDown' });
    expect(chosen()).toHaveTextContent('db-01');
    await fireEvent.keyDown(field(), { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(opener).toHaveFocus();
    expect(onPick).not.toHaveBeenCalled();

    list = await open();
    await fireEvent.input(field(), { target: { value: 'nothing' } });
    expect(list.getByText('No tab matches.')).toBeInTheDocument();
    await fireEvent.input(field(), { target: { value: 'serial' } });
    expect(list.getAllByRole('option')).toHaveLength(1);
    await fireEvent.keyDown(field(), { key: 'Enter' });
    expect(onPick).toHaveBeenCalledWith(2);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('offers no list for a single tab', () => {
    render(Harness, { names: ['db-01'], active: 0, onPick: vi.fn() });
    expect(screen.queryByRole('button', { name: 'List all tabs' })).toBeNull();
  });
});
