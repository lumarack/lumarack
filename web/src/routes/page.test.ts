import { render, screen } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../lib/api';
import { fakeServer } from '../lib/fake-server.test-util';
import Page from '../lib/workspace/Workspace.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

afterEach(() => vi.unstubAllGlobals());

describe('workspace page', () => {
  it('has the three panes as landmarks and honest empty states', async () => {
    fakeServer({ 'GET /api/workspaces': { status: 200, body: { workspaces: [] } } });
    render(Page, { context: apiContext(new Api(() => {})) });
    expect(screen.getByRole('navigation', { name: 'Organization' })).toBeInTheDocument();
    expect(screen.getByRole('region', { name: 'Tabs' })).toBeInTheDocument();
    expect(screen.getByRole('complementary', { name: 'Detail' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { level: 1, name: 'No host open' })).toBeInTheDocument();
    expect(screen.getByText('Nothing selected.')).toBeInTheDocument();
    expect(await screen.findByText(/not a member of any workspace/)).toBeInTheDocument();
  });
});
