import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin } from '../fake-server.test-util';
import TeamServers from './TeamServers.svelte';

const servers = [
  { id: 'a', name: 'Slow', url: 'https://a.example.com' },
  { id: 'b', name: 'Other', url: 'https://b.example.com' },
];
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });

afterEach(() => vi.unstubAllGlobals());

describe('signing in to a team server', () => {
  it('never applies a late answer, or the kind of account, to another server (T142)', async () => {
    let answer = (_: Response) => {};
    const calls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((path: string, init: RequestInit = {}) => {
        calls.push(`${init.method ?? 'GET'} ${path}`);
        if (path === '/api/session') return Promise.resolve(json(admin));
        if (init.method === 'POST') return new Promise<Response>((done) => (answer = done));
        return Promise.resolve(json({ servers }));
      }),
    );
    const api = new Api(() => {});
    await api.session();
    render(TeamServers, { context: apiContext(api) });
    const [first, second] = await screen.findAllByRole('button', { name: 'Sign in' });
    await fireEvent.click(first);
    let dialog = within(await screen.findByRole('dialog', { name: 'Sign in to Slow' }));
    await fireEvent.change(dialog.getByLabelText('Account'), { target: { value: 'directory' } });
    await fireEvent.input(dialog.getByLabelText('Username'), { target: { value: 'ada' } });
    await fireEvent.input(dialog.getByLabelText('Password'), { target: { value: 'pw' } });
    await fireEvent.click(dialog.getByRole('button', { name: 'Sign in' }));
    await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
    await fireEvent.click(second);
    dialog = within(await screen.findByRole('dialog', { name: 'Sign in to Other' }));
    expect(dialog.getByLabelText('Account')).toHaveValue('local');
    await fireEvent.input(dialog.getByLabelText('Password'), { target: { value: 'theirs' } });
    const before = calls.length;
    answer(json({ secondStep: true }));
    await waitFor(() => expect(calls.length).toBeGreaterThan(before));
    expect(dialog.getByLabelText('Password')).toHaveValue('theirs');
    expect(dialog.queryByLabelText('Two-factor code or recovery code')).toBeNull();
  });
});
