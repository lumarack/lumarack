import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import HostKeysDialog from './HostKeysDialog.svelte';
import { readKeyFile } from './host-keys';

const path = '/api/workspaces/w1/host-keys/import';
const host = (n: number, state: string, over: Record<string, unknown> = {}) => ({
  hostId: `h${n}`,
  hostName: `web-0${n}`,
  endpointId: `e${n}`,
  address: `192.0.2.${n}`,
  port: 22,
  via: '',
  state,
  type: 'ssh-ed25519',
  fingerprint: `SHA256:file${n}`,
  otherFingerprint: '',
  ...over,
});
const plan: Reply = {
  status: 200,
  body: {
    format: 'known_hosts',
    keys: 7,
    skipped: 1,
    unmatched: 590,
    hosts: [
      host(1, 'new'),
      host(2, 'new', { hostName: '<b>web</b>', via: 'jump-01' }),
      host(3, 'same'),
      host(4, 'differs', { otherFingerprint: 'SHA256:ours' }),
      host(5, 'unclear'),
      host(6, 'revoked'),
    ],
  },
};

afterEach(() => vi.unstubAllGlobals());

async function show(routes: Record<string, Reply | Reply[]>) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: operator }, ...routes });
  const api = new Api(() => {});
  await api.session();
  render(HostKeysDialog, { context: apiContext(api), props: { workspace: { id: 'w1', name: 'Client A' }, onClose: vi.fn() } });
  const dialog = await screen.findByRole('dialog', { name: 'Import host keys into Client A' });
  const pick = (f: File) => fireEvent.change(within(dialog).getByLabelText('File'), { target: { files: [f] } });
  return { server, d: within(dialog), dialog, pick };
}

describe('importing host keys', () => {
  it('confirms only what is new, shown and left chosen', async () => {
    const { server, d, dialog, pick } = await show({ [`POST ${path}/preview`]: plan, [`POST ${path}`]: { status: 200, body: { confirmed: 1 } } });
    expect(d.getByRole('button', { name: 'Confirm 0 hosts' })).toHaveAttribute('aria-disabled', 'true');
    await pick(new File(['192.0.2.1 ssh-ed25519 AAAA'], 'known_hosts'));
    expect(await d.findByRole('button', { name: 'Confirm 1 host' })).toBeEnabled();
    expect(d.getByRole('status')).toHaveTextContent('2 hosts can be confirmed, 1 already confirmed, 590 without a key');
    expect(dialog.querySelector('b')).toBeNull();
    expect(d.getByRole('checkbox', { name: /through jump-01/ })).not.toBeChecked();
    const other = d.getByRole('region', { name: 'Another key is known: not changed' });
    expect(other).toHaveTextContent('SHA256:file4');
    expect(other).toHaveTextContent('SHA256:ours');
    expect(within(other).queryByRole('checkbox')).toBeNull();
    expect(d.getByRole('region', { name: 'Not usable' })).toHaveTextContent('revoked');
    await fireEvent.click(d.getByRole('checkbox', { name: /through jump-01/ }));
    expect(d.getByRole('button', { name: 'Confirm 2 hosts' })).toBeEnabled();
    await fireEvent.click(d.getByRole('checkbox', { name: /through jump-01/ }));
    await fireEvent.click(d.getByRole('button', { name: 'Confirm 1 host' }));
    expect(await d.findByText(/1 host confirmed/)).toBeInTheDocument();
    expect(server.bodyOf('POST', path)).toEqual({ file: btoa('192.0.2.1 ssh-ed25519 AAAA'), chosen: [{ endpointId: 'e1', fingerprint: 'SHA256:file1' }] });
  });

  it('offers no key that is not on the list', async () => {
    const many = Array.from({ length: 2100 }, (_, i) => host(i + 1, 'new'));
    const { server, d, pick } = await show({
      [`POST ${path}/preview`]: { status: 200, body: { format: 'known_hosts', keys: 2100, skipped: 0, unmatched: 0, hosts: many } },
      [`POST ${path}`]: { status: 200, body: { confirmed: 2000 } },
    });
    await pick(new File(['x'], 'known_hosts'));
    const button = await d.findByText('Confirm 2000 hosts');
    expect(document.querySelectorAll('li input[type=checkbox]')).toHaveLength(2000);
    expect(d.getByText(/first 2000 of 2100/)).toBeInTheDocument();
    await fireEvent.click(button);
    await d.findByText(/2000 hosts confirmed/);
    expect(server.bodyOf('POST', path).chosen).toHaveLength(2000);
  }, 20_000);

  it('says why a file cannot be read', async () => {
    const { d, pick } = await show({ [`POST ${path}/preview`]: { status: 400, body: { error: 'No host keys were found in this file.' } } });
    await pick(new File([], 'empty'));
    expect(await d.findByRole('alert')).toHaveTextContent('empty');
    await pick(new File(['x'], 'x'));
    await waitFor(() => expect(d.getByRole('alert')).toHaveTextContent('No host keys were found'));
  });

  it('sends only the host keys of MobaXterm.ini', async () => {
    const ini = '[Bookmarks]\r\nweb=#109#0\r\n[Passwords]\r\nann@192.0.2.1=S3CRET\r\n[SSH_Hostkeys]\r\nssh-ed25519@22:192.0.2.1=0x1,0x2\r\n[Credentials]\r\nann=S3CRET\r\n';
    const sent = atob((await readKeyFile(new File([ini], 'MobaXterm.ini')))!);
    expect(sent).toBe('[SSH_Hostkeys]\nssh-ed25519@22:192.0.2.1=0x1,0x2\r\n');
    expect(sent).not.toContain('S3CRET');
    const wide = new Uint8Array([0xff, 0xfe, 0x41, 0x00]);
    expect(atob((await readKeyFile(new File([wide], 'keys.reg')))!)).toBe('\xff\xfeA\x00');
    expect(await readKeyFile(new File([new Uint8Array((2 << 20) + 1)], 'big'))).toBeNull();
  });
});
