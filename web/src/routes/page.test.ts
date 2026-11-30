import { render, screen } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import Page from './+page.svelte';

describe('workspace page', () => {
  it('has the three panes as landmarks', () => {
    render(Page);
    expect(screen.getByRole('navigation', { name: 'Organization' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Tabs' })).toBeInTheDocument();
    expect(screen.getByRole('complementary', { name: 'Host detail' })).toBeInTheDocument();
  });

  it('shows honest empty states', () => {
    render(Page);
    expect(screen.getByRole('heading', { level: 1, name: 'No host open' })).toBeInTheDocument();
    expect(screen.getByText('No workspaces yet.')).toBeInTheDocument();
    expect(screen.getByText('No host selected.')).toBeInTheDocument();
  });
});
