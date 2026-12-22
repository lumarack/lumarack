<!--
  Adds or edits one endpoint of a host. The kind is chosen when it is
  added; a BMC endpoint has a driver, a VNC or RDP one its path (and RDP a
  user name and sharing). The server checks the address and port and its
  message is shown in the dialog.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { isRemoteKind } from '../remote/remote';
  import RemoteFields from '../remote/RemoteFields.svelte';
  import { bmcDrivers, endpointKinds, type Endpoint, type EndpointInput, type EndpointKind } from './api';
  import { defaultPorts } from './newhost';

  interface Props {
    hostName: string;
    /** The endpoint to edit, or null to add one. */
    endpoint: Endpoint | null;
    busy: boolean;
    error: string;
    onSave: (kind: EndpointKind, input: EndpointInput) => void;
    onClose: () => void;
    /** The host has an SSH endpoint, or a jump host: VNC and RDP can go through them. */
    hasSsh?: boolean;
    hasJump?: boolean;
  }

  let { hostName, endpoint, busy, error, onSave, onClose, hasSsh = false, hasJump = false }: Props = $props();

  const uid = $props.id();
  const start = untrack(() => endpoint);
  let kind = $state<EndpointKind>(start?.kind ?? 'ssh');
  let address = $state(start?.address ?? '');
  let port = $state(start ? String(start.port) : '');
  let driver = $state(start?.driver ?? '');
  let via = $state<'network' | 'ssh'>(start?.via ?? 'network');
  let username = $state(start?.username ?? '');
  let domain = $state(start?.domain ?? '');
  let share = $state({ ...start?.share });
  let localError = $state('');

  const driverLabel = (d: string) => (d === '' ? 'Detect automatically' : d);

  /** A VNC endpoint on a host with SSH is suggested through it, on its own loopback. */
  function kindChanged() {
    if (kind === 'vnc' && hasSsh && !address.trim()) {
      via = 'ssh';
      address = '127.0.0.1';
    } else if (via === 'ssh' && (!isRemoteKind(kind) || kind === 'rdp') && address.trim() === '127.0.0.1') {
      via = 'network';
      address = '';
    }
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    const p = port.trim() || String(defaultPorts[kind]);
    if (!/^\d{1,5}$/.test(p)) {
      localError = 'The port must be a whole number between 1 and 65535.';
      return;
    }
    localError = '';
    const remote =
      kind === 'vnc' ? { via } : kind === 'rdp' ? { via, username: username.trim(), domain: domain.trim(), share } : {};
    onSave(kind, { address: address.trim(), port: Number(p), driver: kind === 'bmc' ? driver : '', ...remote });
  }
</script>

<Dialog title={endpoint ? `Edit ${endpoint.kind} endpoint of ${hostName}` : `Add an endpoint to ${hostName}`} {onClose}>
  <form class="lr-dialog__form" onsubmit={submit}>
    {#if !endpoint}
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-kind">Kind</label>
        <select id="{uid}-kind" class="lr-input" bind:value={kind} onchange={kindChanged}>
          {#each endpointKinds as k (k)}<option value={k}>{k}</option>{/each}
        </select>
      </div>
    {/if}
    <Input label="Address" mono required autocomplete="off" bind:value={address} help="An IP address or DNS name." />
    <Input label="Port" mono inputmode="numeric" autocomplete="off" bind:value={port} help="Empty for {defaultPorts[kind]}." />
    {#if kind === 'bmc'}
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-driver">Driver</label>
        <select id="{uid}-driver" class="lr-input" bind:value={driver}>
          {#each bmcDrivers as d (d)}<option value={d}>{driverLabel(d)}</option>{/each}
        </select>
      </div>
    {/if}
    {#if isRemoteKind(kind)}
      <RemoteFields {kind} bind:via bind:username bind:domain bind:share bind:address {hasSsh} {hasJump} />
    {/if}
    {#if localError || error}<p class="lr-field__error" role="alert">{localError || error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose} disabled={busy}>Cancel</Button>
      <Button type="submit" variant="primary" disabled={busy}>{endpoint ? 'Save endpoint' : 'Add endpoint'}</Button>
    </div>
  </form>
</Dialog>
