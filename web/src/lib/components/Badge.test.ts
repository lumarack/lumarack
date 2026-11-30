import { render, screen } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import Badge from './Badge.svelte';

describe('Badge', () => {
  it.each(['ok', 'warn', 'crit', 'unknown'] as const)('shows the word next to the %s dot', (status) => {
    const { container } = render(Badge, { status, label: 'Fan alert' });
    expect(screen.getByText('Fan alert')).toHaveClass('lr-badge', `lr-badge--${status}`);
    expect(container.querySelector('.lr-badge__dot')).toHaveAttribute('aria-hidden', 'true');
  });
});
