// Copying the stored BMC login for the card's own login page (0.19, T189).
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import BmcLoginCopy from './BmcLoginCopy.svelte';

const ws = '/api/workspaces/w1';
const secret = 'Invented-Passw0rd';
const need: Reply = { status: 403, body: { error: 'Confirm that it is you first.', code: 'confirm_required', method: 'passphrase' } };
const good: Reply = { status: 200, body: { secret } };
const pin = (over: object = {}) => ({
  kind: 'bmc', driver: 'idrac', address: '192.0.2.10', port: 443, state: 'pinned', pinned: null, pending: null,
  bmcProfile: { id: 'p1', name: 'BMC', username: 'svc-bmc' }, ...over,
});
const read = (over: object = {}): Reply => ({ status: 200, body: pin(over) });
const other = { bmcProfile: { id: 'p2', name: 'New', username: 'svc-new' } };
const waits = {
  hostId: 'h1', hostName: 'db-01', endpointId: 'e1', kind: 'bmc', profileId: 'p1', profileName: 'BMC', username: 'svc-bmc', address: '192.0.2.10', port: 443, key: 'k',
};

function show(reveal: Reply | Reply[], { role = 'admin', card = read() as Reply | Reply[], waiting = [] as object[], secretType = 'password' } = {}) {
  const server = fakeServer({
    [`GET ${ws}/hosts/h1/endpoints/e1/tls-pin`]: card,
    [`GET ${ws}/login-addresses?host=h1`]: { status: 200, body: { addresses: waiting, more: false } },
    [`GET ${ws}/credential-profiles`]: {
      status: 200,
      body: { profiles: [{ id: 'p1', name: 'BMC', kind: 'bmc', secretType, username: 'svc-bmc', comment: '', createdAt: null, rotatedAt: null, keyLocked: false, revision: 1 }] },
    },
    [`POST ${ws}/credential-profiles/p1/reveal`]: reveal,
  });
  const writeText = vi.fn(async () => {});
  vi.stubGlobal('navigator', Object.assign(Object.create(navigator), { clipboard: { writeText } }));
  const view = render(BmcLoginCopy, {
    context: apiContext(new Api(() => {})),
    props: { workspace: { id: 'w1', name: 'Client A', role: role as 'admin', runFleet: false }, hostId: 'h1', hostName: 'db-01', endpointId: 'e1' },
  });
  return { server, writeText, view };
}
const name = 'Copy the BMC user name of db-01';
const password = 'Copy the BMC password of db-01';
const settle = () => new Promise((r) => setTimeout(r, 30));

afterEach(() => vi.unstubAllGlobals());

describe('BmcLoginCopy', () => {
  it('copies the user name without asking the server for the secret', async () => {
    const { server, writeText } = show(good);
    await fireEvent.click(await screen.findByRole('button', { name }));
    expect(await screen.findByRole('status')).toHaveTextContent('User name copied.');
    expect(writeText).toHaveBeenCalledWith('svc-bmc');
    expect(server.writes()).toEqual([]);
  });

  it('copies the password after the confirmation, and never shows it', async () => {
    const { server, writeText } = show([need, good]);
    await fireEvent.click(await screen.findByRole('button', { name: password }));
    const dialog = await screen.findByRole('dialog', { name: password });
    expect(dialog).toHaveTextContent(/for 192\.0\.2\.10:443.*audit log/);
    expect(writeText).not.toHaveBeenCalled();
    await fireEvent.input(screen.getByLabelText('Vault passphrase'), { target: { value: 'invented phrase' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Confirm and copy' }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(secret));
    expect(await screen.findByRole('status')).toHaveTextContent(/audit log\. The clipboard is not cleared later/);
    expect(server.bodyOf('POST', `${ws}/credential-profiles/p1/reveal`)).toEqual({ passphrase: 'invented phrase' });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(document.documentElement.outerHTML).not.toContain(secret);
  });

  it('keeps asking after a wrong answer', async () => {
    const { server, writeText } = show([need, { status: 403, body: { error: 'That is not the vault passphrase.' } }]);
    await fireEvent.click(await screen.findByRole('button', { name: password }));
    await screen.findByRole('dialog');
    await fireEvent.input(screen.getByLabelText('Vault passphrase'), { target: { value: 'wrong' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Confirm and copy' }));
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(writeText).not.toHaveBeenCalled();
  });

  it('copies nothing that arrives after it is gone', async () => {
    const { writeText, view } = show(good);
    await fireEvent.click(await screen.findByRole('button', { name: password }));
    view.unmount();
    await settle();
    expect(writeText).not.toHaveBeenCalled();
  });

  it('gives an operator the user name only', async () => {
    show(good, { role: 'operator' });
    await screen.findByRole('button', { name });
    expect(screen.queryByRole('button', { name: password })).toBeNull();
  });

  it('offers nothing without a stored login', async () => {
    const { server } = show(good, { card: read({ bmcProfile: null }) });
    await waitFor(() => expect(server.calls).toHaveLength(1));
    await settle();
    expect(screen.queryByRole('button')).toBeNull();
  });

  it.each([
    ['another login was assigned', read(other)],
    ['the card has another address', read({ address: '198.51.100.7' })],
  ])('copies nothing at first when %s since it was read', async (_, now) => {
    const { server, writeText } = show(good, { card: [read(), now] });
    await fireEvent.click(await screen.findByRole('button', { name: password }));
    expect(await screen.findByRole('alert')).toHaveTextContent('has changed');
    expect(server.writes()).toEqual([]);
    expect(writeText).not.toHaveBeenCalled();
  });

  it('takes the question back when another login is assigned meanwhile', async () => {
    const { server } = show(need, { card: [read(), read(), read(other)] });
    await fireEvent.click(await screen.findByRole('button', { name: password }));
    await screen.findByRole('dialog');
    await fireEvent.focus(window);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.writes()).toHaveLength(1);
  });

  it.each([
    ['the certificate is not confirmed', { card: read({ state: 'pending' }) }, /certificate of 192\.0\.2\.10:443 is not confirmed/],
    ['the certificate changed', { card: read({ state: 'changed' }) }, /is not confirmed/],
    ['nobody confirmed the address', { waiting: [waits] }, /Nobody has confirmed yet/],
    ['the login is a key', { secretType: 'private_key' }, /not a password/],
  ])('copies no password when %s', async (_, how, text) => {
    const { server, writeText } = show(good, how);
    await fireEvent.click(await screen.findByRole('button', { name: password }));
    expect(await screen.findByRole('alert')).toHaveTextContent(text);
    expect(server.writes()).toEqual([]);
    expect(writeText).not.toHaveBeenCalled();
  });

  it('closes the question, and copies nothing, once the page is hidden', async () => {
    const { view, writeText } = show([need, { ...good, after: settle() }]);
    await fireEvent.click(await screen.findByRole('button', { name: password }));
    await fireEvent.input(await screen.findByLabelText('Vault passphrase'), { target: { value: 'invented phrase' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Confirm and copy' }));
    await view.rerender({ visible: false });
    expect(screen.queryByRole('dialog')).toBeNull();
    await settle();
    await settle();
    expect(writeText).not.toHaveBeenCalled();
  });
});
