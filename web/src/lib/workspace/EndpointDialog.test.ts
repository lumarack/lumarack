// A VNC endpoint's stored password and consent (R0.12).
import { fireEvent, render, screen } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import type { ApiResult } from '../api';
import type { ConnectionTest, Endpoint, ProfileName } from './api';
import EndpointDialog from './EndpointDialog.svelte';

const profiles: ProfileName[] = [
  { id: 'p9', name: 'KVM', kind: 'vnc' },
  { id: 'p1', name: 'root', kind: 'ssh' },
];
const endpoint: Endpoint = {
  id: 'e9',
  kind: 'vnc',
  address: '10.0.0.9',
  port: 5900,
  driver: '',
  via: 'network',
  credential: 'p9',
  credentialUnverified: true,
  credentialPath: 'direct',
};

function open(props: Partial<{ endpoint: Endpoint; isAdmin: boolean; jumpHost: string | null; onTest: (i: unknown) => Promise<ApiResult<ConnectionTest>> }> = {}) {
  const onSave = vi.fn();
  render(EndpointDialog, {
    hostName: 'kvm-01',
    endpoint,
    busy: false,
    error: '',
    onSave,
    onClose: () => {},
    isAdmin: true,
    profiles,
    jumpHost: '',
    ...props,
  });
  return onSave;
}

const consent = () => screen.getByRole('checkbox', { name: /without verifying the server/ });
const save = () => fireEvent.click(screen.getByRole('button', { name: 'Save endpoint' }));

describe('a VNC endpoint’s stored password', () => {
  it('offers only VNC profiles and keeps a consent that still applies', async () => {
    const onSave = open();
    expect(screen.queryByRole('option', { name: 'root' })).toBeNull();
    expect(consent()).toBeChecked();
    await save();
    expect(onSave.mock.calls[0][1]).toMatchObject({ credential: 'p9', credentialUnverified: true });
  });

  it('asks again for another destination', async () => {
    const onSave = open();
    await fireEvent.input(screen.getByLabelText('Address'), { target: { value: '10.0.0.10' } });
    expect(consent()).not.toBeChecked();
    await save();
    expect(onSave.mock.calls[0][1]).toMatchObject({ credential: 'p9', credentialUnverified: false });
  });

  it('says when a consent no longer applies, and does not give it again by itself', async () => {
    const onSave = open({ jumpHost: 'h7' });
    expect(screen.getByText(/no longer applies/)).toBeInTheDocument();
    expect(consent()).not.toBeChecked();
    await save();
    expect(onSave.mock.calls[0][1]).toMatchObject({ credentialUnverified: false });
  });

  it('needs no consent through SSH to the host itself', async () => {
    open({ endpoint: { ...endpoint, via: 'ssh', address: '127.0.0.1', credentialUnverified: false, credentialPath: 'ssh' } });
    expect(screen.queryByRole('checkbox', { name: /without verifying/ })).toBeNull();
    expect(screen.getByText(/without further consent/)).toBeInTheDocument();
  });

  it('sends nothing of it for someone who may not manage credentials', async () => {
    const onSave = open({ isAdmin: false });
    expect(screen.getByLabelText('Stored password')).toBeDisabled();
    expect(consent()).toBeDisabled();
    await save();
    expect(onSave.mock.calls[0][1]).not.toHaveProperty('credential');
    expect(onSave.mock.calls[0][1]).not.toHaveProperty('credentialUnverified');
  });
});

describe('a new address', () => {
  const ssh: Endpoint = { id: 'e1', kind: 'ssh', address: '10.0.0.5', port: 22, driver: '' };
  const move = () => fireEvent.input(screen.getByLabelText('Address'), { target: { value: '10.0.0.6' } });

  it('says that the confirmed identity is removed and no login is sent before an admin confirms', async () => {
    open({ endpoint: ssh });
    expect(screen.queryByText(/confirmed host key is removed/)).toBeNull();
    await move();
    expect(screen.getByText(/confirmed host key is removed/)).toHaveTextContent('not sent until an admin confirms');
  });

  it('tests the address in the form when asked, and drops the answer when it changes', async () => {
    const onTest = vi.fn(async () => ({
      ok: true as const,
      status: 200,
      data: { fingerprint: 'SHA256:abc', keyType: 'ssh-ed25519', sameKeyAs: ['web-02'], otherKeyThan: [] },
    }));
    open({ endpoint: ssh, jumpHost: 'j1', onTest });
    await move();
    expect(onTest).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
    expect(onTest).toHaveBeenCalledExactlyOnceWith({ kind: 'ssh', address: '10.0.0.6', port: 22, jumpHostId: 'j1' });
    expect(await screen.findByText(/Same key as web-02.*No login was sent/)).toBeInTheDocument();
    await fireEvent.input(screen.getByLabelText('Port'), { target: { value: '2222' } });
    expect(screen.queryByText(/It answers/)).toBeNull();
  });

  it('offers no test through a jump host the member may not see', () => {
    open({ endpoint: ssh, jumpHost: null, onTest: vi.fn() });
    expect(screen.queryByRole('button', { name: 'Test connection' })).toBeNull();
  });
});

describe('the switch for untried BMC drivers', () => {
  const bmc: Endpoint = { id: 'e2', kind: 'bmc', address: '10.0.0.2', port: 443, driver: 'idrac', experimentalLogin: true };
  const auto = () => screen.queryByRole('checkbox', { name: /Log in to the panel by itself/ });

  it('is off after a new address or driver, and can be turned on again', async () => {
    const onSave = open({ endpoint: bmc });
    expect(auto()).toBeChecked();
    await fireEvent.input(screen.getByLabelText(/Address/), { target: { value: '10.0.0.3' } });
    expect(auto()).not.toBeChecked();
    await fireEvent.click(auto()!);
    await save();
    expect(onSave.mock.calls[0][1]).toMatchObject({ address: '10.0.0.3', experimentalLogin: true });
    await fireEvent.change(screen.getByLabelText('Driver'), { target: { value: 'ilo' } });
    expect(auto()).not.toBeChecked();
    await fireEvent.change(screen.getByLabelText('Driver'), { target: { value: 'redfish' } });
    expect(auto()).toBeNull();
    await save();
    expect(onSave.mock.calls[1][1]).not.toHaveProperty('experimentalLogin');
  });

  it('is shown to others and sent by admins only', async () => {
    const onSave = open({ endpoint: bmc, isAdmin: false });
    expect(auto()).toBeDisabled();
    await save();
    expect(onSave.mock.calls[0][1]).not.toHaveProperty('experimentalLogin');
  });
});
