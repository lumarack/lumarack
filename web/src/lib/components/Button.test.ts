import { fireEvent, render, screen } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import { describe, expect, it, vi } from 'vitest';
import Button from './Button.svelte';

const text = (s: string) => createRawSnippet(() => ({ render: () => `<span>${s}</span>` }));
const icon = createRawSnippet(() => ({ render: () => '<svg aria-hidden="true"></svg>' }));

describe('Button', () => {
  it.each(['primary', 'secondary', 'ghost', 'danger'] as const)('renders the %s variant', (variant) => {
    render(Button, { variant, children: text('Power on') });
    const button = screen.getByRole('button', { name: 'Power on' });
    expect(button).toHaveClass('lr-btn', `lr-btn--${variant}`);
  });

  it('defaults to a secondary type="button"', () => {
    render(Button, { children: text('Cancel') });
    const button = screen.getByRole('button', { name: 'Cancel' });
    expect(button).toHaveClass('lr-btn--secondary');
    expect(button).toHaveAttribute('type', 'button');
  });

  it('calls onclick when enabled', async () => {
    const onclick = vi.fn();
    render(Button, { onclick, children: text('Reboot 3 hosts') });
    await fireEvent.click(screen.getByRole('button'));
    expect(onclick).toHaveBeenCalledOnce();
  });

  it('gives an icon-only button its accessible name', () => {
    render(Button, { variant: 'ghost', icon, 'aria-label': 'Open BMC panel' });
    expect(screen.getByRole('button', { name: 'Open BMC panel' })).toBeInTheDocument();
  });

  it('uses native disabled without a reason', async () => {
    const onclick = vi.fn();
    render(Button, { disabled: true, onclick, children: text('Power off') });
    const button = screen.getByRole('button');
    expect(button).toBeDisabled();
    await fireEvent.click(button);
    expect(onclick).not.toHaveBeenCalled();
  });

  it('keeps a disabled button with a reason focusable and explains why', async () => {
    const onclick = vi.fn();
    render(Button, {
      disabled: true,
      disabledReason: 'The vault is sealed',
      onclick,
      children: text('Connect'),
    });
    const button = screen.getByRole('button', { name: 'Connect' });
    expect(button).not.toBeDisabled();
    expect(button).toHaveAttribute('aria-disabled', 'true');
    expect(button).toHaveAttribute('title', 'The vault is sealed');
    button.focus();
    expect(button).toHaveFocus();
    await fireEvent.click(button);
    expect(onclick).not.toHaveBeenCalled();
  });
});
