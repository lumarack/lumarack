import { fireEvent, render, screen, within } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import ButtonBar from './ButtonBar.svelte';
import type { Macro } from './macro';
import { MacroStore } from './store.svelte';

const macro = (id: string, name: string): Macro => ({
  id,
  scope: 'personal',
  name,
  body: 'uptime',
  params: [],
  shortcut: '',
  revision: 1,
  updatedByName: '',
  updatedAt: '',
});

describe('macro bar', () => {
  const setup = (place: 'top' | 'bottom' = 'top') => {
    const store = new MacroStore(new Api(() => {}), 'w1');
    store.macros = [macro('a', 'Alpha'), macro('b', 'Beta')];
    store.prefs = { sent: {}, shortcuts: {}, pinned: ['b'] };
    const props = { store, place, onUse: vi.fn(), onPanel: vi.fn(), onMove: vi.fn(), onHide: vi.fn(), onRecord: vi.fn() };
    render(ButtonBar, { props });
    return { props, bar: screen.getByRole('toolbar', { name: 'Macros' }) };
  };
  const names = (bar: HTMLElement) => within(bar).getAllByRole('button').map((b) => b.textContent?.trim() || b.getAttribute('aria-label'));

  it('shows every macro, pinned first, and moves along with the arrow keys', async () => {
    const { bar, props } = setup();
    expect(names(bar)).toEqual(['Macros', 'Beta', 'Alpha', 'Record', 'Move the macro bar to the bottom', 'Hide the macro bar']);
    within(bar).getByRole('button', { name: 'Beta' }).focus();
    await fireEvent.keyDown(document.activeElement!, { key: 'ArrowRight' });
    expect(document.activeElement).toHaveTextContent('Alpha');
    await fireEvent.keyDown(document.activeElement!, { key: 'Home' });
    expect(document.activeElement).toHaveTextContent('Macros');
    await fireEvent.click(within(bar).getByRole('button', { name: 'Alpha' }));
    expect(props.onUse).toHaveBeenCalledWith(props.store.macros[0]);
  });

  it('moves to the other side and hides', async () => {
    const { bar, props } = setup('bottom');
    await fireEvent.click(within(bar).getByRole('button', { name: 'Move the macro bar to the top' }));
    expect(props.onMove).toHaveBeenCalledWith('top');
    await fireEvent.click(within(bar).getByRole('button', { name: 'Hide the macro bar' }));
    expect(props.onHide).toHaveBeenCalled();
  });
});
