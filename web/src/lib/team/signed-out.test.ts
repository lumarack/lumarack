// A team window whose server ended the session is signed out, as a web page
// is on 401 (R0.12, T143): nothing of the server stays on the screen.
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import { describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import AppShell from '../auth/AppShell.svelte';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { promptKey } from '../terminal/prompt';

vi.mock('./team', () => ({
  teamId: 'abcd',
  apiHref: (path: string) => path,
  socketHref: (path: string) => path,
}));

const answer = (status: number, code: string) => async () => Response.json({ error: 'no', code }, { status });

describe('a team window', () => {
  it('ends its session on team_signed_out', async () => {
    const ended = vi.fn();
    await new Api(ended, answer(409, 'team_signed_out')).send('GET', '/api/session');
    expect(ended).toHaveBeenCalledOnce();
  });

  it('keeps it on another refusal', async () => {
    const ended = vi.fn();
    await new Api(ended, answer(409, 'team_password_change')).send('GET', '/api/session');
    expect(ended).not.toHaveBeenCalled();
  });

  it('takes the page off the screen, without a login form, and keeps it off', async () => {
    const replies: Record<string, Reply> = {
      'GET /api/setup': { status: 200, body: { setupRequired: false } },
      'GET /api/session': { status: 200, body: operator },
      'GET /api/vault/status': { status: 200, body: { state: 'unsealed' } },
    };
    fakeServer(replies);
    render(AppShell, { children: createRawSnippet(() => ({ render: () => '<p>Server content</p>' })) });
    expect(await screen.findByText('Server content')).toBeInTheDocument();

    const gone: Reply = { status: 409, body: { error: 'Signed out.', code: 'team_signed_out' } };
    replies['GET /api/session'] = gone;
    replies['GET /api/setup'] = gone;
    window.dispatchEvent(new Event('focus'));
    await waitFor(() => expect(screen.queryByText('Server content')).toBeNull());
    expect(screen.getByText(/Sign in again from the main window/)).toBeInTheDocument();
    expect(screen.queryByLabelText('Password')).toBeNull();

    await fireEvent.click(screen.getByRole('button', { name: 'Try again' }));
    expect(await screen.findByRole('button', { name: 'Try again' })).toBeInTheDocument();
    expect(screen.queryByText('Server content')).toBeNull();
  });

  it('keeps a shell prompt choice of its own', () => {
    expect(promptKey).toBe('lumarack-shell-prompt.abcd');
  });
});
