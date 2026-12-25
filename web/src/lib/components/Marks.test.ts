import { render, screen } from '@testing-library/svelte';
import Cable from '@lucide/svelte/icons/cable';
import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import RecordingMark, { pulseMs } from './RecordingMark.svelte';
import TabMark from './TabMark.svelte';

afterEach(() => vi.useRealTimers());

describe('TabMark', () => {
  it('shows the short word and says the full one', () => {
    render(TabMark, { icon: TriangleAlert, name: 'Telnet, unencrypted', short: 'Telnet', warn: true });
    expect(screen.getByTitle('Telnet, unencrypted')).toHaveClass('lr-tabmark--warn');
    expect(screen.getByText('Telnet')).toHaveAttribute('aria-hidden', 'true');
    expect(screen.getByText('Telnet, unencrypted')).toHaveClass('lr-visually-hidden');
  });

  it('can be an icon with a name alone', () => {
    render(TabMark, { icon: Cable, name: 'Serial' });
    expect(screen.getByText('Serial')).toHaveClass('lr-visually-hidden');
    expect(screen.getByTitle('Serial').querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
  });
});

describe('RecordingMark', () => {
  it('is named Recording and pulses only at first', async () => {
    vi.useFakeTimers();
    render(RecordingMark);
    const mark = screen.getByTitle('Recording');
    expect(screen.getByText('Recording')).toHaveClass('lr-visually-hidden');
    expect(screen.getByText('R')).toHaveAttribute('aria-hidden', 'true');
    expect(mark).toHaveClass('lr-recmark--pulse');
    vi.advanceTimersByTime(pulseMs);
    await tick();
    expect(mark).not.toHaveClass('lr-recmark--pulse');
  });
});
