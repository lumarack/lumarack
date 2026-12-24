import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, expect, it } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer } from '../fake-server.test-util';
import AddressNotice from './AddressNotice.svelte';
import { addressesChanged } from './addresses.svelte';

afterEach(cleanup);
const base = '/api/workspaces/w1/login-addresses';
const one = { hostId: 'h1', hostName: 'web-01', endpointId: 'e1', kind: 'ssh', profileId: 'p1', profileName: 'root', username: 'root', address: '10.0.0.9', port: 22, key: 'SHA256:x' };

it('asks for a proof and sends exactly what was shown', async () => {
  const server = fakeServer({
    [`GET ${base}?host=h1`]: [{ status: 200, body: { addresses: [one], more: false } }, { status: 200, body: { addresses: [], more: false } }],
    [`POST ${base}/confirm`]: [
      { status: 403, body: { error: 'Confirm that it is you first.', code: 'confirm_required', method: 'password' } },
      { status: 200, body: { confirmed: 1 } },
    ],
  });
  render(AddressNotice, { props: { workspace: 'w1', hostId: 'h1' }, context: apiContext(new Api(() => {})) });
  expect(screen.queryByRole('dialog')).toBeNull();
  await fireEvent.click(await screen.findByRole('button', { name: 'Confirm address' }));
  const dialog = within(await screen.findByRole('dialog'));
  expect(dialog.getByText('10.0.0.9:22')).toBeTruthy();
  await fireEvent.click(dialog.getByRole('button', { name: 'Allow this address' }));
  await fireEvent.input(await dialog.findByLabelText('Your password'), { target: { value: 'my-login-password' } });
  await fireEvent.click(dialog.getByRole('button', { name: 'Confirm and allow' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  expect(server.bodyOf('POST', `${base}/confirm`)).toEqual({ addresses: [one], proof: { password: 'my-login-password' } });
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Confirm address' })).toBeNull());
});

it('asks at once after a key of this host was confirmed, not of another', async () => {
  fakeServer({ [`GET ${base}?host=h1`]: [{ status: 200, body: { addresses: [], more: false } }, { status: 200, body: { addresses: [one], more: false } }] });
  render(AddressNotice, { props: { workspace: 'w1', hostId: 'h1' }, context: apiContext(new Api(() => {})) });
  await new Promise((r) => setTimeout(r));
  addressesChanged('h2');
  await screen.findByRole('button', { name: 'Confirm address' });
  expect(screen.queryByRole('dialog')).toBeNull();
  addressesChanged('h1');
  await screen.findByRole('dialog');
});
