<!--
  Adds or edits one endpoint of a host. The kind is chosen when it is
  added; a BMC endpoint has a driver and, once added, a switch for its login, a VNC or RDP one its path (and RDP a
  user name and sharing). A VNC one may name a stored password (R0.12),
  which only an admin changes. The server checks the address and port and its
  message is shown in the dialog.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { errorText, type ApiResult } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { isRemoteKind } from '../remote/remote';
  import RemoteFields from '../remote/RemoteFields.svelte';
  import VncCredential from '../remote/VncCredential.svelte';
  import { bmcDrivers, endpointKinds, loginDrivers, type ConnectionTest, type Endpoint, type EndpointInput, type EndpointKind, type ProfileName } from './api';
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
    /** Only admins assign stored passwords (T45). */
    isAdmin?: boolean;
    /** Null while loading or after a failed load (profilesError says why). */
    profiles?: ProfileName[] | null;
    profilesError?: string;
    /** The host's resolved jump host: '' for none, null when not known. */
    jumpHost?: string | null;
    /** Connects without any login and says what answered; absent where it is not offered. */
    onTest?: (input: { kind: 'ssh' | 'bmc' | 'https'; address: string; port: number; jumpHostId: string }) => Promise<ApiResult<ConnectionTest>>;
  }

  let { hostName, endpoint, busy, error, onSave, onClose, hasSsh = false, hasJump = false, isAdmin = false, profiles = null, profilesError = '', jumpHost = null, onTest }: Props =
    $props();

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
  let credential = $state(start?.credential ?? '');
  let consent = $state(false);

  /** The path as the server names it for a consent; null when it cannot be told. */
  const pathOf = (v: string) => (v === 'ssh' ? 'ssh' : jumpHost === null ? null : jumpHost ? `jump:${jumpHost}` : 'direct');
  const loopback = (a: string) => /^(localhost|::1|127(\.\d{1,3}){3})$/i.test(a.trim());
  /** Through SSH to the host itself, the pinned SSH connection proves who answers. */
  const proven = $derived(via === 'ssh' && loopback(address));
  /** A consent given for a path the endpoint no longer takes. */
  const stale = $derived.by(() => {
    if (!start?.credentialUnverified || (start.via === 'ssh' && loopback(start.address))) return false;
    const now = pathOf(start.via ?? 'network');
    return now !== null && start.credentialPath !== now;
  });
  const moved = $derived(!!start && (address.trim() !== start.address || port.trim() !== String(start.port) || via !== start.via));
  // A consent is for one destination and path: a changed one is asked again.
  $effect.pre(() => {
    void [address, port, via];
    consent = untrack(() => !moved && !stale && !!start?.credentialUnverified);
  });

  /** The device behind the endpoint may be another one: what was confirmed for it no longer counts. */
  const relocated = $derived(!!start && (address.trim() !== start.address || (port.trim() || String(defaultPorts[kind])) !== String(start.port)));
  /** The switch for untried drivers: it holds for one device and driver, so a change of either turns it off. */
  let autoLogin = $state(!!start?.experimentalLogin);
  $effect.pre(() => {
    void [relocated, driver];
    autoLogin = untrack(() => !relocated && driver === start?.driver && !!start?.experimentalLogin);
  });

  // SSH goes through the host's jump host, so the test needs to know it.
  const testable = $derived(!!onTest && !isRemoteKind(kind) && (kind !== 'ssh' || jumpHost !== null));
  let testing = $state(false);
  let answer = $state<{ text: string; bad: boolean } | null>(null);
  let turn = 0;
  $effect.pre(() => {
    void [kind, address, port];
    turn++;
    testing = false;
    answer = null;
  });

  async function test() {
    if (!onTest || testing || isRemoteKind(kind)) return;
    const p = Number(port.trim() || defaultPorts[kind]);
    if (!address.trim() || !Number.isInteger(p)) {
      answer = { text: 'Enter an address and a port first.', bad: true };
      return;
    }
    const at = ++turn;
    testing = true;
    answer = null;
    const res = await onTest({ kind: kind as 'ssh' | 'bmc' | 'https', address: address.trim(), port: p, jumpHostId: kind === 'ssh' ? (jumpHost ?? '') : '' });
    if (at !== turn) return;
    testing = false;
    if (!res.ok) answer = { text: errorText(res), bad: true };
    else {
      const same = res.data.sameKeyAs.length ? ` Same key as ${res.data.sameKeyAs.join(', ')}.` : '';
      answer = { text: `It answers.${res.data.fingerprint ? ` Host key ${res.data.fingerprint}.` : ''}${same} No login was sent.`, bad: false };
    }
  }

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
    // Sent only by those who may change it, and only when there is something to say.
    const stored =
      kind === 'vnc' && isAdmin && (credential || start?.credential)
        ? { credential, credentialUnverified: !!credential && !proven && consent }
        : {};
    const auto = start && isAdmin && kind === 'bmc' && driver in loginDrivers ? { experimentalLogin: autoLogin } : {};
    onSave(kind, { address: address.trim(), port: Number(p), driver: kind === 'bmc' ? driver : '', ...remote, ...stored, ...auto });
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
    {#if relocated}
      <p class="lr-dialog__notice" role="status">
        {#if kind === 'vnc'}
          Another device may answer here.
          {start?.credential ? 'The stored password is not carried over by itself.' : 'Nothing stored is sent to it.'}
        {:else if kind === 'rdp'}
          Another device may answer here. Remote Desktop asks for the password and checks the server itself.
        {:else}
          Another device may answer here, so the confirmed {kind === 'ssh' ? 'host key' : 'certificate'} is removed. The login stays
          assigned, but it is not sent until an admin confirms the {kind === 'ssh' ? 'host key' : 'certificate'} at the new address.
          Open {kind === 'ssh' ? 'terminals and files' : 'panels'} to the old address are closed.
        {/if}
        Recordings and the audit log keep the old address.
      </p>
    {/if}
    {#if testable}
      <div class="test">
        <Button onclick={test} aria-disabled={testing}>Test connection</Button>
        <span role="status" class="small">
          {#if testing}Connecting…{:else if answer}<span class={answer.bad ? 'lr-field__error' : ''}>{answer.text}</span>{/if}
        </span>
      </div>
    {/if}
    {#if kind === 'bmc'}
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-driver">Driver</label>
        <select id="{uid}-driver" class="lr-input" bind:value={driver}>
          {#each bmcDrivers as d (d)}<option value={d}>{driverLabel(d)}</option>{/each}
        </select>
      </div>
      {#if start && driver in loginDrivers}
        <div class="lr-field">
          <label class="lr-setting__toggle small">
            <input type="checkbox" bind:checked={autoLogin} disabled={!isAdmin} aria-describedby="{uid}-auto-help" />
            Log in to the panel by itself (experimental)
          </label>
          <p id="{uid}-auto-help" class="lr-field__help">
            Meant for {loginDrivers[driver]}. This was written from published descriptions and has not been tried with a real
            card: parts of the panel or its console may not work. Each time a panel opens, the stored BMC login is sent once, after
            the certificate check. If that fails, you get the card's own login page, as with this turned off. If the card still
            shows its login page while you are logged in, type anything there: it is not sent.
            {#if !isAdmin}Only an admin can change this.{/if}
          </p>
        </div>
      {/if}
    {/if}
    {#if isRemoteKind(kind)}
      <RemoteFields {kind} bind:via bind:username bind:domain bind:share bind:address {hasSsh} {hasJump} />
    {/if}
    {#if kind === 'vnc'}
      <VncCredential
        bind:credential
        bind:consent
        {isAdmin}
        {profiles}
        {profilesError}
        {proven}
        {stale}
        removes={!isAdmin && moved && !!start?.credential}
      />
    {/if}
    {#if localError || error}<p class="lr-field__error" role="alert">{localError || error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose} disabled={busy}>Cancel</Button>
      <Button type="submit" variant="primary" disabled={busy}>{endpoint ? 'Save endpoint' : 'Add endpoint'}</Button>
    </div>
  </form>
</Dialog>

<style>
  .test {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
    overflow-wrap: anywhere;
  }
</style>
