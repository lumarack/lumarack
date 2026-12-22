import { fireEvent, screen } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { paneSizes } from '../shell';
import { press, start } from './connect.test-util';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
vi.mock('../terminal/xterm', () => ({ createTerminal: vi.fn() }));

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

describe.each([
  ['organization', 'tree', 'ArrowRight'],
  ['detail', 'detail', 'ArrowLeft'],
] as const)('the %s pane', (name, side, wider) => {
  const separator = () => screen.queryByRole('separator', { name: `Resize the ${name} pane` });

  it('widens with the arrow that points away from it, and is remembered', async () => {
    const { container } = await start();
    await press(separator()!, wider);
    const want = String(paneSizes[side].initial + 16);
    expect(container.querySelector<HTMLElement>('main')!.style.getPropertyValue(`--${side === 'tree' ? 'tree' : 'detail'}-user`)).toBe(want);
    expect(localStorage.getItem(paneSizes[side].key)).toBe(want);
  });

  it('collapses with Enter or the button, and stays so', async () => {
    const first = await start();
    await press(separator()!, 'Enter');
    expect(separator()).not.toBeInTheDocument();
    const show = screen.getByRole('button', { name: `Show the ${name} pane` });
    expect(show).toHaveAttribute('aria-expanded', 'false');
    expect(show).toHaveFocus();
    first.unmount();
    await start();
    await fireEvent.click(screen.getByRole('button', { name: `Show the ${name} pane` }));
    expect(separator()).toBeInTheDocument();
    expect(localStorage.getItem(paneSizes[side].collapsedKey)).toBeNull();
  });
});
