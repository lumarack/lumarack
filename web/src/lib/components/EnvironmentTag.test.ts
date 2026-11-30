import { render, screen } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import EnvironmentTag from './EnvironmentTag.svelte';

describe('EnvironmentTag', () => {
  it.each(['prod', 'staging', 'lab'] as const)('always shows the word %s', (environment) => {
    render(EnvironmentTag, { environment });
    expect(screen.getByText(environment)).toHaveClass('lr-env', `lr-env--${environment}`);
  });
});
