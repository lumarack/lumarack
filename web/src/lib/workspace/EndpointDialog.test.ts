// A VNC endpoint's stored password and consent (R0.12).
import { fireEvent, render, screen } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import type { Endpoint, ProfileName } from './api';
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

function open(props: Partial<{ endpoint: Endpoint; isAdmin: boolean; jumpHost: string | null }> = {}) {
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
