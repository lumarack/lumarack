<!--
  An SSH endpoint's host key: its state and fingerprint for every member.
  Operators and admins fetch the device's key; admins confirm a waiting key
  after seeing what will be sent to the device (address, jump hosts, the
  resolved credential profile and SSH user), and reset the pin. Controls a
  role cannot use are hidden; the server still decides.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import IdentityHelp from './IdentityHelp.svelte';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import { addressesChanged } from '../credentials/addresses.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { relativeTime } from '../time';
  import type { Environment, Status } from '../types';
  import {
    canEdit,
    confirmHostKey,
    fetchHostKey,
    getHostKey,
    resetHostKey,
    type Endpoint,
    type HostKey,
    type KeyState,
    type Workspace,
  } from './api';

  interface Props {
    workspace: Workspace;
    hostId: string;
    hostName: string;
    endpointId: string;
    environment: Environment | null;
    /** What was confirmed before the address or port changed. */
    former?: Endpoint['former'];
  }

  let { workspace, hostId, hostName, endpointId, environment, former }: Props = $props();

  const api = getApi();
  const canFetch = $derived(canEdit(workspace.role));
  const isAdmin = $derived(workspace.role === 'admin');
  const states: Record<KeyState, { status: Status; label: string }> = {
    none: { status: 'unknown', label: 'Not fetched yet' },
    pinned: { status: 'ok', label: 'Pinned' },
    pending: { status: 'warn', label: 'Waiting for an admin' },
    changed: { status: 'crit', label: 'Key changed' },
  };
  const fetched: Record<string, string> = {
    pinned: 'The key matches the pin.',
    pending: 'The key now waits for an admin to confirm it.',
    changed: 'The device offered a different key. It waits for an admin.',
  };

  let key = $state<HostKey | null>(null);
  let loadError = $state('');
  let message = $state('');
  let error = $state('');
  let busy = $state(false);
  let open = $state<'confirm' | 'reset' | null>(null);
  let formError = $state('');
  /** The confirm dialog shows what the server read when it opened, never an older copy. */
  let fresh = $state(false);

  const shown = $derived(key?.pending ?? key?.pinned ?? null);
  // The address comes from the server, read with the key: never the panel's own copy.
  const address = $derived(key ? (key.address.includes(':') ? `[${key.address}]:${key.port}` : `${key.address}:${key.port}`) : '');
  const by = (k: { by: string; byName: string | null }) => k.byName ?? 'a former member';

  async function load() {
    loadError = '';
    const res = await getHostKey(api, workspace.id, hostId, endpointId);
    if (res.ok) key = res.data;
    else loadError = errorText(res);
  }

  async function fetchKey() {
    if (busy) return;
    busy = true;
    message = '';
    error = '';
    const res = await fetchHostKey(api, workspace.id, hostId, endpointId);
    busy = false;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    message = fetched[res.data.state] ?? '';
    await load();
  }

  async function begin(o: 'confirm' | 'reset') {
    formError = '';
    message = '';
    error = '';
    fresh = false;
    open = o;
    await load();
    fresh = !loadError;
  }

  function close() {
    if (!busy) open = null;
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !key) return;
    busy = true;
    formError = '';
    const res =
      open === 'confirm' && key.pending
        ? await confirmHostKey(api, workspace.id, hostId, endpointId, key.pending.fingerprint)
        : await resetHostKey(api, workspace.id, hostId, endpointId);
    busy = false;
    if (!res.ok) {
      formError = errorText(res);
      // A key that changed meanwhile is shown again, never pinned unseen.
      if (res.status === 409) await load();
      return;
    }
    message = open === 'confirm' ? 'The key is pinned.' : 'The pin is removed.';
    if (open === 'confirm') addressesChanged(hostId);
    open = null;
    await load();
  }

  void load();
</script>

<div class="hostkey" id="hostkey-{endpointId}" tabindex="-1">
  {#if loadError}
    <span class="lr-field__error" role="alert">Host key: {loadError}</span>
  {:else if !key}
    <span class="small muted" role="status">Loading host key…</span>
  {:else}
    <span class="small muted">Host key: <Badge status={states[key.state].status} label={states[key.state].label} /></span>
    {#if key.state === 'changed' && key.pinned && key.pending}
      <span class="small muted">Pinned: <span class="mono-small value">{key.pinned.fingerprint}</span></span>
      <span class="small muted">Offered: <span class="mono-small value">{key.pending.fingerprint}</span></span>
    {:else if shown}<span class="mono-small value" aria-label="Fingerprint">{shown.fingerprint}</span>{/if}
    <IdentityHelp what="host key" state={key.state} offered={key.pending?.fingerprint} {former} />
    {#if canFetch || (isAdmin && key.state !== 'none')}
      <div class="actions">
        {#if canFetch}<Button onclick={fetchKey} disabled={busy}>Fetch key</Button>{/if}
        {#if isAdmin && key.pending}<Button variant="primary" onclick={() => begin('confirm')} disabled={busy}>Confirm</Button>{/if}
        {#if isAdmin && key.state !== 'none'}<Button onclick={() => begin('reset')} disabled={busy}>Reset pin</Button>{/if}
      </div>
    {/if}
  {/if}
  {#if busy && !open}<span class="small muted" role="status">Fetching the key…</span>{/if}
  {#if message}<span class="small muted" role="status">{message}</span>{/if}
  {#if error}<span class="lr-field__error" role="alert">{error}</span>{/if}
</div>

{#if open === 'confirm' && key?.pending}
  {@const k = key.pending}
  <Dialog title="Confirm the SSH host key of {hostName}?" onClose={close}>
    <form class="lr-dialog__form" onsubmit={submit}>
      <p class="lr-dialog__body">
        Confirm only a key you checked on the device. Once pinned, this credential goes to the device on every connection.
      </p>
      {#if key.pinned}
        <p class="lr-dialog__notice">
          This key replaces a different pinned key, <span class="mono-small">{key.pinned.fingerprint}</span>. Confirm only if you
          know why the device's key changed.
        </p>
      {/if}
      <dl class="facts">
        <dt class="small muted">Host</dt>
        <dd><span class="lr-dialog__value">{hostName}</span> <EnvironmentTag {environment} /></dd>
        <dt class="small muted">Address</dt>
        <dd class="mono-small value">{address}</dd>
        <dt class="small muted">Fingerprint (SHA-256)</dt>
        <dd class="mono-small value">{k.fingerprint}</dd>
        <dt class="small muted">Key type</dt>
        <dd class="mono-small value">{k.type}</dd>
        <dt class="small muted">Observed</dt>
        <dd class="value">by {by(k)}, <time datetime={k.at} title={new Date(k.at).toLocaleString()}>{relativeTime(new Date(k.at))}</time></dd>
        <dt class="small muted">SSH credential profile</dt>
        <dd class="value">
          {#if key.sshProfile}
            <span class="lr-dialog__value">{key.sshProfile.name || 'Unknown profile'}</span>, username
            <span class="mono-small">{key.sshProfile.username || 'unknown'}</span>
          {:else}
            None set
          {/if}
        </dd>
        <dt class="small muted">SSH user</dt>
        <dd class="value">
          {#if key.sshUser}<span class="mono-small">{key.sshUser}</span> (replaces the profile's username){:else}The profile's username{/if}
        </dd>
        <dt class="small muted">Jump hosts</dt>
        <dd class="value">
          {#if key.jumpChain.length === 0}
            None, connected directly
          {:else}
            <ol class="chain" aria-label="Jump hosts, nearest first">
              {#each key.jumpChain as j (j.id)}<li>{j.name || 'Unknown host'}</li>{/each}
            </ol>
          {/if}
        </dd>
      </dl>
      {#if key.chainChanged}
        <p class="lr-dialog__notice">The key was fetched through other jump hosts than the host now uses, so it cannot be confirmed. Fetch the key again.</p>
      {/if}
      {#if key.jumpChainRefused}
        <p class="lr-dialog__notice">The jump host chain is refused: a loop, more than 4 jump hosts, or a jump host without exactly one SSH endpoint. Connections fail until it is fixed.</p>
      {/if}
      {#if formError}<p class="lr-field__error" role="alert">{formError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={close} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy || !fresh || key.chainChanged}>Confirm key</Button>
      </div>
    </form>
  </Dialog>
{:else if open === 'reset' && key}
  <Dialog title="Reset the SSH host key pin of {hostName}?" onClose={close}>
    <form class="lr-dialog__form" onsubmit={submit}>
      <p class="lr-dialog__body">
        The pinned and waiting keys of <span class="mono-small">{address}</span> are removed. Nobody can connect until an admin confirms
        a key again.
      </p>
      {#if formError}<p class="lr-field__error" role="alert">{formError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={close} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="danger" disabled={busy || !fresh}>Reset pin</Button>
      </div>
    </form>
  </Dialog>
{/if}

<style>
  .hostkey {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .muted {
    color: var(--ink-200);
  }

  .value {
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .facts {
    display: grid;
    grid-template-columns: max-content 1fr;
    gap: var(--space-1) var(--space-3);
    margin: 0;
  }

  .facts dd {
    margin: 0;
    min-width: 0;
  }

  .chain {
    margin: 0;
    padding-left: var(--space-6);
  }
</style>
