import { fireEvent, render, screen } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import Input from './Input.svelte';

describe('Input', () => {
  it('associates the visible label with the input', () => {
    render(Input, { label: 'CIDR range', placeholder: '10.20.0.0/24' });
    const input = screen.getByLabelText('CIDR range');
    expect(input).toHaveClass('lr-input');
    expect(input).not.toHaveClass('lr-input--mono');
    expect(input).not.toHaveAttribute('aria-invalid');
  });

  it('describes the input with help text', () => {
    render(Input, { label: 'CIDR range', help: 'Up to a /16.' });
    expect(screen.getByLabelText('CIDR range')).toHaveAccessibleDescription('Up to a /16.');
  });

  it('replaces help text with the error and marks the input invalid', () => {
    render(Input, {
      label: 'CIDR range',
      help: 'Up to a /16.',
      error: 'Enter a range such as 10.20.0.0/24.',
    });
    const input = screen.getByLabelText('CIDR range');
    expect(input).toHaveAttribute('aria-invalid', 'true');
    expect(input).toHaveAccessibleDescription('Enter a range such as 10.20.0.0/24.');
    expect(screen.queryByText('Up to a /16.')).not.toBeInTheDocument();
  });

  it('uses the mono style for values compared character by character', () => {
    render(Input, { label: 'Address', mono: true });
    expect(screen.getByLabelText('Address')).toHaveClass('lr-input', 'lr-input--mono');
  });

  it('gives each instance its own id', () => {
    render(Input, { label: 'First' });
    render(Input, { label: 'Second' });
    expect(screen.getByLabelText('First').id).not.toBe(screen.getByLabelText('Second').id);
  });

  it('reflects typed text', async () => {
    render(Input, { label: 'Host name', value: 'db' });
    const input = screen.getByLabelText<HTMLInputElement>('Host name');
    expect(input.value).toBe('db');
    await fireEvent.input(input, { target: { value: 'db-prod-03' } });
    expect(input.value).toBe('db-prod-03');
  });
});
