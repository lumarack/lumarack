import { fireEvent, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { hostRow, openUnfiled, press, settle, start, ws } from './connect.test-util';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn(), pushState: vi.fn(), goto: vi.fn() }));
vi.mock('../terminal/xterm', () => ({ createTerminal: vi.fn() }));

afterEach(() => vi.unstubAllGlobals());

// A prod panel asks first, which shows that a host was opened without a terminal.
const asked = () => screen.queryByRole('dialog', { name: 'Open the BMC panel of prod host live-01?' });

describe('the hostClick setting', () => {
  it('set to show details, only selects on a click and opens on a double click', async () => {
    const { server } = await start({ hostClick: 'details' });
    await openUnfiled();
    await fireEvent.click(hostRow('live-01'), { detail: 1 });
    await settle();
    expect(hostRow('live-01')).toHaveAttribute('aria-selected', 'true');
    expect(asked()).not.toBeInTheDocument();
    expect(server.writes().some((c) => c.path === `${ws}/recent`)).toBe(false);
    await fireEvent.click(hostRow('live-01'), { detail: 2 });
    await vi.waitFor(() => expect(asked()).toBeInTheDocument());
  });

  it('set to show details, still opens on Enter', async () => {
    await start({ hostClick: 'details' });
    await openUnfiled();
    await press(hostRow('live-01'), 'Enter');
    await vi.waitFor(() => expect(asked()).toBeInTheDocument());
  });

  it('by default opens on one click', async () => {
    await start({ hostClick: 'unset' });
    await openUnfiled();
    await fireEvent.click(hostRow('live-01'), { detail: 1 });
    await vi.waitFor(() => expect(asked()).toBeInTheDocument());
  });
});
