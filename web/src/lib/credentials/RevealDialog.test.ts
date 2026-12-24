import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import type { Profile } from './api';
import RevealDialog from './RevealDialog.svelte';

const profile = { id: 'p1', name: 'DC1', secretType: 'password' } as Profile;
const need: Reply = {
  status: 403,
  body: { error: 'Confirm that it is you first.', code: 'confirm_required', method: 'provider', provider: 'corp', providerName: 'Corp SSO' },
};

afterEach(() => vi.unstubAllGlobals());

function show(url: string) {
  const server = fakeServer({
    'POST /api/workspaces/w1/credential-profiles/p1/reveal': need,
    'POST /api/confirm/provider': { status: 200, body: { url } },
  });
  const go = vi.fn();
  render(RevealDialog, { props: { workspace: 'w1', profile, onClose: () => {}, go }, context: apiContext(new Api(() => {})) });
  return { server, go };
}

describe('confirming at the sign-in provider (R0.15)', () => {
  it('goes to the provider and says how to come back', async () => {
    const { server, go } = show('https://sso.example.test/authorize');
    const button = await screen.findByRole('button', { name: 'Confirm at Corp SSO' });
    expect(screen.getByRole('dialog')).toHaveTextContent('comes back to Credential profiles');
    expect(screen.getByRole('dialog')).toHaveTextContent('works for 5 minutes');
    await fireEvent.click(button);
    await waitFor(() => expect(go).toHaveBeenCalledWith('https://sso.example.test/authorize'));
    expect(server.bodyOf('POST', '/api/confirm/provider')).toEqual({});
  });

  it('refuses an address that is not https', async () => {
    const { go } = show('javascript:alert(1)');
    await fireEvent.click(await screen.findByRole('button', { name: 'Confirm at Corp SSO' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('cannot be used');
    expect(go).not.toHaveBeenCalled();
  });
});
