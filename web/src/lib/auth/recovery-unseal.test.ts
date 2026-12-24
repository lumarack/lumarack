import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, type Reply } from '../fake-server.test-util';
import SecondStep from '../totp/SecondStep.svelte';
import NewPassphraseOffer, { offerMs } from './NewPassphraseOffer.svelte';
import VaultBanner from './VaultBanner.svelte';

const typo: Reply = { status: 400, body: { code: 'invalid_recovery_key', error: 'This is not a recovery key.' } };
const wrong: Reply = { status: 400, body: { error: 'This is not the recovery key of this vault.' } };
const done: Reply = { status: 204 };

afterEach(() => vi.unstubAllGlobals());

async function api() {
  const a = new Api(() => {});
  await a.session();
  return a;
}
const session: Reply = { status: 200, body: admin };
const field = (label: string) => screen.getByLabelText<HTMLInputElement>(label);
const type = (label: string, value: string) => fireEvent.input(field(label), { target: { value } });
const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));

describe.each([
  ['the vault banner', '/api/vault/unseal'],
  ['the second login step', '/api/login/totp/unseal'],
])('unsealing with the recovery key from %s', (where, path) => {
  it('keeps the key only after a typing error', async () => {
    const server = fakeServer({ 'GET /api/session': session, [`POST ${path}`]: [typo, wrong, done] });
    const onRecovered = vi.fn();
    const context = apiContext(await api());
    if (path === '/api/vault/unseal') render(VaultBanner, { props: { admin: true, onChange: () => {}, onRecovered }, context });
    else render(SecondStep, { props: { factor: { vaultSealed: true, canUnseal: true }, onLogin: () => {}, onRestart: () => {} }, context });

    await click('Use the recovery key');
    for (const left of ['lrk1-typed', '']) {
      await type('Recovery key', 'lrk1-typed');
      await click('Unseal vault');
      await waitFor(() => expect(screen.getByRole('button', { name: 'Unseal vault' })).not.toBeDisabled());
      await waitFor(() => expect(field('Recovery key').value).toBe(left));
    }
    expect(onRecovered).not.toHaveBeenCalled();
    await type('Recovery key', 'lrk1-typed');
    await click('Unseal vault');
    await waitFor(() => expect(server.writes()).toHaveLength(3));
    expect(server.bodyOf('POST', path)).toEqual({ recoveryKey: 'lrk1-typed' });
    if (where === 'the vault banner') await waitFor(() => expect(onRecovered).toHaveBeenCalledWith('lrk1-typed'));
    else expect(await screen.findByText(/The vault is unsealed/)).toBeInTheDocument();
  });
});

describe('the offer of a new passphrase', () => {
  it('ends after five minutes', async () => {
    fakeServer({ 'GET /api/session': session });
    const context = apiContext(await api());
    vi.useFakeTimers();
    try {
      const onExpired = vi.fn();
      const view = render(NewPassphraseOffer, { props: { recoveryKey: 'the-key', onDone: () => {}, onExpired }, context });
      vi.advanceTimersByTime(offerMs - 1);
      expect(onExpired).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1);
      expect(onExpired).toHaveBeenCalledOnce();
      view.unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it('sets it with the recovery key and clears what was typed', async () => {
    const path = '/api/vault/passphrase';
    const server = fakeServer({
      'GET /api/session': session,
      [`POST ${path}`]: [{ status: 429, body: { error: 'Too many attempts.' } }, done],
    });
    const onDone = vi.fn();
    render(NewPassphraseOffer, { props: { recoveryKey: 'the-key', onDone, onExpired: () => {} }, context: apiContext(await api()) });
    for (const attempt of [0, 1]) {
      await type('New passphrase', 'a-new-passphrase');
      await type('Repeat the new passphrase', 'a-new-passphrase');
      await click('Set new passphrase');
      expect(field('New passphrase').value).toBe('');
      expect(field('Repeat the new passphrase').value).toBe('');
      if (attempt === 0) expect(await screen.findByRole('alert')).toHaveTextContent('Too many attempts.');
    }
    await waitFor(() => expect(onDone).toHaveBeenCalledWith(true));
    expect(server.bodyOf('POST', path)).toEqual({ recoveryKey: 'the-key', newPassphrase: 'a-new-passphrase' });
  });

  it('can be left for later', async () => {
    const onDone = vi.fn();
    render(NewPassphraseOffer, { props: { recoveryKey: 'the-key', onDone, onExpired: () => {} }, context: apiContext(new Api(() => {})) });
    await click('Later');
    expect(onDone).toHaveBeenCalledWith(false);
  });
});
