// A team window whose server ended the session is signed out, as a web page
// is on 401 (R0.12, T143): nothing of the server stays on the screen.
import { describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { promptKey } from '../terminal/prompt';

vi.mock('./team', () => ({
  teamId: 'abcd',
  apiHref: (path: string) => `/api/desktop/team/abcd${path}`,
  socketHref: (path: string) => `/api/desktop/team/abcd/socket${path}`,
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

  it('keeps a shell prompt choice of its own', () => {
    expect(promptKey).toBe('lumarack-shell-prompt.abcd');
  });
});
