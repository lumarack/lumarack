import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, type Reply } from '../fake-server.test-util';
import Vault from './Vault.svelte';

const change = '/api/vault/passphrase';
const keyPath = '/api/vault/recovery-key';
const secret = `LRK1-${Array.from({ length: 14 }, (_, i) => `AB${String(i).padStart(2, '0')}`).join('-')}`;
const next = 'a-new-passphrase';

async function start(routes: Record<string, Reply | Reply[]> = {}) {
  const server = fakeServer({
    'GET /api/session': { status: 200, body: admin },
    [`GET ${keyPath}`]: { status: 200, body: { exists: false } },
    ...routes,
  });
  const api = new Api(() => {});
  await api.session();
  const view = render(Vault, { context: apiContext(api) });
  return { server, view };
}

const form = (name: string) => screen.getByRole('form', { name });
const passForm = () => form('Change the vault passphrase');
const field = (label: string, scope = passForm()) => within(scope).getByLabelText<HTMLInputElement>(label);
const type = (label: string, value: string, scope = passForm()) => fireEvent.input(field(label, scope), { target: { value } });
const send = () => fireEvent.click(within(passForm()).getByRole('button', { name: 'Change passphrase' }));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('changing the vault passphrase', () => {
  it('checks the new one, sends once and clears everything', async () => {
    const { server } = await start({ [`POST ${change}`]: { status: 204 } });
    const all = ['Current passphrase', 'New passphrase', 'Repeat the new passphrase'];
    for (const [a, b, why] of [
      [next, `${next}x`, 'The passphrases do not match.'],
      ['short', 'short', 'at least 12 bytes'],
    ]) {
      await type(all[0], 'the-old-passphrase');
      await type(all[1], a);
      await type(all[2], b);
      await send();
      expect(await screen.findByRole('alert')).toHaveTextContent(why);
      for (const l of all) expect(field(l).value).toBe('');
    }
    expect(server.writes()).toHaveLength(0);
    await type(all[0], 'the-old-passphrase');
    await type(all[1], next);
    await type(all[2], next);
    await send();
    expect(await screen.findByText('The passphrase was changed.')).toBeInTheDocument();
    expect(server.bodyOf('POST', change)).toEqual({ passphrase: 'the-old-passphrase', newPassphrase: next });
    for (const l of all) expect(field(l).value).toBe('');
  });

  it('takes the recovery key, keeping it only after a typing error', async () => {
    const { server } = await start({
      [`POST ${change}`]: [
        { status: 400, body: { code: 'invalid_recovery_key', error: 'This is not a recovery key.' } },
        { status: 403, body: { code: 'wrong_recovery_key', error: 'This is not the recovery key of this vault.' } },
      ],
    });
    await fireEvent.click(screen.getByRole('button', { name: 'I lost the passphrase' }));
    for (const left of ['typed-key', '']) {
      await type('Recovery key', 'typed-key');
      await type('New passphrase', next);
      await type('Repeat the new passphrase', next);
      await send();
      await waitFor(() => expect(field('Recovery key').value).toBe(left));
      expect(field('New passphrase').value).toBe('');
    }
    expect(server.bodyOf('POST', change)).toEqual({ recoveryKey: 'typed-key', newPassphrase: next });
    expect(screen.getByRole('alert')).toHaveTextContent('not the recovery key of this vault');
  });
});

describe('the recovery key', () => {
  const card = () => form('Recovery key');
  const create = async (name = 'Create recovery key') => {
    await waitFor(() => expect(screen.queryByRole('form', { name: 'Recovery key' })).not.toBeNull());
    await type('Current passphrase', 'the-old-passphrase', card());
    await fireEvent.click(within(card()).getByRole('button', { name }));
    return screen.findByRole('dialog', { name: 'Your recovery key' });
  };
  const created: Reply = { status: 200, body: { secret } };

  it('is shown once, and Done waits for the tick box', async () => {
    const write = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText: write } });
    const logs = (['log', 'info', 'warn', 'error'] as const).map((m) => vi.spyOn(console, m));
    const { server } = await start({ [`POST ${keyPath}`]: created });
    const dialog = await create();
    expect(server.bodyOf('POST', keyPath)).toEqual({ passphrase: 'the-old-passphrase' });
    const rows = [...dialog.querySelectorAll('.lr-recoverykey__row')].map((r) => r.textContent);
    expect(rows).toHaveLength(4);
    expect(rows.join('')).toBe(secret);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Copy' }));
    expect(write).toHaveBeenCalledWith(secret);
    const done = within(dialog).getByRole('button', { name: 'Done' });
    expect(done).toBeDisabled();
    await fireEvent.click(within(dialog).getByRole('checkbox', { name: 'I have saved it' }));
    await fireEvent.click(done);
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.body.innerHTML).not.toContain('AB13');
    expect(field('Current passphrase', card()).value).toBe('');
    expect(within(card()).getByRole('button', { name: 'Replace recovery key' })).toBeInTheDocument();
    expect(JSON.stringify([logs.map((l) => l.mock.calls), { ...localStorage }, { ...sessionStorage }, location.href])).not.toContain('AB13');
  });

  it('asks once before closing unsaved', async () => {
    await start({ [`POST ${keyPath}`]: created });
    const dialog = await create();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Close dialog' }));
    expect(within(dialog).getByRole('alert')).toHaveTextContent('cannot be shown again');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Close without saving' }));
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('prints only a sheet with the key, removed afterwards', async () => {
    let printed = '';
    vi.stubGlobal('print', () => (printed = document.querySelector('body > .lr-printsheet')?.textContent ?? ''));
    await start({ [`POST ${keyPath}`]: created });
    const dialog = await create();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Print' }));
    expect(printed).toContain('AB00');
    expect(printed).toContain('Keep it offline');
    window.dispatchEvent(new Event('afterprint'));
    expect(document.querySelector('.lr-printsheet')).toBeNull();
  });

  it('saves a small text file', async () => {
    const blobs: Blob[] = [];
    URL.createObjectURL = vi.fn((b: Blob) => (blobs.push(b), 'blob:x'));
    URL.revokeObjectURL = vi.fn();
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    await start({ [`POST ${keyPath}`]: created });
    const dialog = await create();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save as file' }));
    expect(click).toHaveBeenCalled();
    expect(await blobs[0].text()).toContain(secret);
  });

  it('is revoked with the passphrase', async () => {
    const { server } = await start({
      [`GET ${keyPath}`]: { status: 200, body: { exists: true } },
      [`POST ${keyPath}/revoke`]: [{ status: 403, body: { code: 'wrong_passphrase', error: 'The unseal passphrase is wrong.' } }, { status: 204 }],
    });
    const revoke = () => fireEvent.click(screen.getByRole('button', { name: 'Revoke recovery key' }));
    await screen.findByRole('form', { name: 'Recovery key' });
    expect(screen.getByText(/Backups made before can still be opened/)).toBeInTheDocument();
    await revoke();
    expect(screen.getByRole('alert')).toHaveTextContent('Enter the current passphrase');
    for (const result of ['The unseal passphrase is wrong.', 'The recovery key was revoked.']) {
      await type('Current passphrase', 'the-old-passphrase', card());
      await revoke();
      expect(await screen.findByText(result)).toBeInTheDocument();
      expect(field('Current passphrase', card()).value).toBe('');
    }
    expect(server.bodyOf('POST', `${keyPath}/revoke`)).toEqual({ passphrase: 'the-old-passphrase' });
  });

  it('says to unseal first', async () => {
    await start({ [`GET ${keyPath}`]: { status: 423, body: { error: 'sealed', code: 'vault_sealed' } } });
    expect(await screen.findByRole('alert')).toHaveTextContent('Unseal the vault first.');
  });
});

describe('a new data key', () => {
  const path = '/api/vault/data-key';
  const done = { secrets: 12, unreadable: 0, backup: 'lumarack-x.db', droppedKey: false, recoveryKey: secret, number: 3 };
  const dialog = () => within(screen.getByRole('dialog'));
  const fill = async () => {
    await fireEvent.input(dialog().getByLabelText('Current passphrase'), { target: { value: 'the-old-passphrase' } });
    await fireEvent.click(dialog().getByRole('button', { name: 'Make a new data key' }));
  };

  it('says what it cannot do, then shows the new recovery key once', async () => {
    const { server } = await start({ [`POST ${path}`]: { status: 200, body: done } });
    await fireEvent.click(screen.getByRole('button', { name: 'Make a new data key…' }));
    expect(screen.getByRole('dialog')).toHaveTextContent('This does not protect old copies.');
    await fireEvent.input(dialog().getByLabelText('Current passphrase'), { target: { value: 'the-old-passphrase' } });
    expect(dialog().getByRole('button', { name: 'Make a new data key' })).toBeDisabled();
    await fireEvent.click(dialog().getByRole('checkbox', { name: 'I understand' }));
    await fill();
    await screen.findByText(/12 stored secrets were encrypted again/);
    expect(server.bodyOf('POST', path)).toEqual({ passphrase: 'the-old-passphrase', dropKey: false });
    expect(screen.getByRole('dialog')).toHaveTextContent('AB00');
  });

  it('waits for an answer that takes long, and for one that was lost on the way', async () => {
    const { server } = await start({
      [`GET ${keyPath}`]: { status: 200, body: { exists: true, cleaning: true } },
      [`POST ${path}`]: { status: 202, body: { running: true } },
      [`POST ${path}/result`]: [{ status: 502, body: {} }, { status: 200, body: done }],
    });
    expect(await screen.findByText(/still holds what the old data key encrypted/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Make a new data key…' }));
    await fireEvent.click(dialog().getByRole('checkbox', { name: 'I understand' }));
    await fill();
    await screen.findByText(/12 stored secrets were encrypted again/, {}, { timeout: 5000 });
    expect(screen.getByRole('dialog')).toHaveTextContent('AB00');
    expect(server.calls.filter((c) => c.path === path)).toHaveLength(1);
  });

  it('shows a recovery key that still waits, or says that the old one is dead', async () => {
    const unseen = { status: 200, body: { exists: true, unseen: true } };
    const told = await start({ [`GET ${keyPath}`]: unseen, [`POST ${path}/result`]: { status: 200, body: done }, [`POST ${path}/shown`]: { status: 204 } });
    expect(await screen.findByRole('dialog')).toHaveTextContent('AB00');
    await waitFor(() => expect(told.server.bodyOf('POST', `${path}/shown`)).toEqual({ number: 3 }));
    cleanup();
    vi.unstubAllGlobals();
    await start({ [`GET ${keyPath}`]: unseen, [`POST ${path}/result`]: { status: 404, body: { error: 'x', code: 'no_result' } } });
    expect(await screen.findByText(/Your old recovery key does not work any more/)).toBeInTheDocument();
  });

  it('says that the replacement of a key nobody saw is on screen', async () => {
    const { server } = await start({
      [`GET ${keyPath}`]: { status: 200, body: { exists: true, unseen: true, number: 3 } },
      [`POST ${path}/result`]: { status: 404, body: { error: 'x', code: 'no_result' } },
      [`POST ${keyPath}`]: { status: 200, body: { secret } },
      [`POST ${path}/shown`]: { status: 204 },
    });
    await screen.findByText(/Your old recovery key does not work any more/);
    const card = within(screen.getByRole('form', { name: 'Recovery key' }));
    await fireEvent.input(card.getByLabelText('Current passphrase'), { target: { value: 'the-old-passphrase' } });
    await fireEvent.click(card.getByRole('button', { name: 'Replace recovery key' }));
    expect(await screen.findByRole('dialog', { name: 'Your recovery key' })).toHaveTextContent('AB00');
    await waitFor(() => expect(server.bodyOf('POST', `${path}/shown`)).toEqual({ number: 3 }));
    expect(screen.queryByText(/Your old recovery key does not work any more/)).toBeNull();
  });

  it('leaves the answer to the dialog that waits for it', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const waits = { status: 202, body: { running: true } };
    const { server } = await start({
      [`GET ${keyPath}`]: [{ status: 200, body: { exists: true, cleaning: true } }, { status: 200, body: { exists: true, cleaning: true, unseen: true, number: 3 } }],
      [`POST ${path}`]: waits,
      [`POST ${path}/result`]: waits,
    });
    await screen.findByText(/still holds what the old data key encrypted/);
    await fireEvent.click(screen.getByRole('button', { name: 'Make a new data key…' }));
    await fireEvent.click(dialog().getByRole('checkbox', { name: 'I understand' }));
    await fill();
    await vi.advanceTimersByTimeAsync(16_000);
    const asked = server.calls.filter((c) => c.path === `${path}/result`).length;
    expect(server.calls.filter((c) => c.path === keyPath)).toHaveLength(2);
    expect(asked).toBeLessThanOrEqual(16); // once a second by the dialog, never by the page
    expect(screen.queryByText(/Your old recovery key does not work any more/)).toBeNull();
    cleanup();
    vi.useRealTimers();
  });

  it('offers to go on without a key file that cannot be read', async () => {
    const { server } = await start({
      [`POST ${path}`]: [{ status: 409, body: { error: 'It cannot read the key now.', code: 'key_needed' } }, { status: 200, body: { ...done, droppedKey: true, recoveryKey: '' } }],
    });
    await fireEvent.click(screen.getByRole('button', { name: 'Make a new data key…' }));
    await fireEvent.click(dialog().getByRole('checkbox', { name: 'I understand' }));
    await fill();
    await fireEvent.click(await screen.findByRole('checkbox', { name: /Go on without it/ }));
    await fill();
    await screen.findByText(/does not open the vault any more/);
    expect(server.bodyOf('POST', path)).toEqual({ passphrase: 'the-old-passphrase', dropKey: true });
  });
});
