<!--
  A BMC or HTTPS endpoint's certificate pin: its state and fingerprint for
  every member. Operators and admins fetch the device's certificate; admins
  confirm a waiting certificate after seeing what will be sent to the
  device (address, how it speaks TLS, the resolved BMC credential profile),
  and reset the pin. Controls a role cannot use are hidden; the server
  still decides.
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
    confirmTLSPin,
    fetchCertificate,
    getTLSPin,
    resetTLSPin,
    type CertInfo,
    type Endpoint,
    type KeyState,
    type TLSPin,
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
    /** Opens the endpoint's panel; only for roles with connect, shown once the pin is confirmed. */
    onOpenPanel?: () => void;
  }

  let { workspace, hostId, hostName, endpointId, environment, former, onOpenPanel }: Props = $props();

  const api = getApi();
  const canFetch = $derived(canEdit(workspace.role));
  const isAdmin = $derived(workspace.role === 'admin');
  const states: Record<KeyState, { status: Status; label: string }> = {
    none: { status: 'unknown', label: 'Not pinned' },
    pinned: { status: 'ok', label: 'Pinned' },
    pending: { status: 'warn', label: 'Waiting for an admin' },
    changed: { status: 'crit', label: 'Certificate changed' },
  };
  const fetched: Record<string, string> = {
    pinned: 'The certificate matches the pin.',
    pending: 'The certificate now waits for an admin to confirm it.',
    changed: 'The device offered a different key. It waits for an admin.',
  };

  let pin = $state<TLSPin | null>(null);
  let loadError = $state('');
  let message = $state('');
  let error = $state('');
  let busy = $state(false);
  let open = $state<'confirm' | 'reset' | null>(null);
  let formError = $state('');
  /** The confirm dialog shows what the server read when it opened, never an older copy. */
  let fresh = $state(false);

  const shown = $derived(pin?.pending ?? pin?.pinned ?? null);
  // The address comes from the server, read with the pin: never the panel's own copy.
  const address = $derived(pin ? (pin.address.includes(':') ? `[${pin.address}]:${pin.port}` : `${pin.address}:${pin.port}`) : '');
  const by = (c: CertInfo) => c.byName ?? 'a former member';
  const day = (iso: string) => iso.slice(0, 10);
  const expired = (c: CertInfo) => new Date(c.notAfter).getTime() < Date.now();

  async function load() {
    loadError = '';
    const res = await getTLSPin(api, workspace.id, hostId, endpointId);
    if (res.ok) pin = res.data;
    else loadError = errorText(res);
  }

  async function fetchCert() {
    if (busy) return;
    busy = true;
    message = '';
    error = '';
    const res = await fetchCertificate(api, workspace.id, hostId, endpointId);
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
    if (busy || !pin) return;
    busy = true;
    formError = '';
    const res =
      open === 'confirm' && pin.pending
        ? await confirmTLSPin(api, workspace.id, hostId, endpointId, pin.pending)
        : await resetTLSPin(api, workspace.id, hostId, endpointId);
    if (!res.ok) {
      formError = errorText(res);
      // A certificate that changed meanwhile is shown again, never pinned unseen.
      if (res.status === 409) await load();
      busy = false;
      // Nothing waits any more: close, so a later certificate never reopens this dialog.
      if (open === 'confirm' && !pin?.pending) {
        open = null;
        error = formError;
      }
      return;
    }
    message = open === 'confirm' ? 'The certificate is pinned.' : 'The pin is removed.';
    if (open === 'confirm') addressesChanged(hostId);
    open = null;
    await load();
    busy = false;
  }

  void load();
</script>

<div class="tlspin" id="tlspin-{endpointId}" tabindex="-1">
  {#if loadError}
    <span class="lr-field__error" role="alert">TLS certificate: {loadError}</span>
  {:else if !pin}
    <span class="small muted" role="status">Loading TLS certificate…</span>
  {:else}
    <span class="small muted">
      TLS certificate: <Badge status={states[pin.state].status} label={states[pin.state].label} />
      {#if shown?.profile === 'legacy'}<Badge status="warn" label="Legacy TLS" />{/if}
    </span>
    {#if pin.state === 'changed' && pin.pinned && pin.pending}
      <span class="small muted">Pinned: <span class="mono-small value">{pin.pinned.fingerprint}</span></span>
      <span class="small muted">Offered: <span class="mono-small value">{pin.pending.fingerprint}</span></span>
    {:else if shown}<span class="mono-small value" aria-label="Fingerprint">{shown.fingerprint}</span>{/if}
    <IdentityHelp what="certificate" state={pin.state} offered={pin.pending?.fingerprint} {former} />
    {#if (onOpenPanel && pin.state === 'pinned') || canFetch || (isAdmin && pin.state !== 'none')}
      <div class="actions">
        {#if onOpenPanel && pin.state === 'pinned'}
          <Button variant="primary" aria-label="Open BMC panel of {hostName}" onclick={onOpenPanel}>Open panel</Button>
          <EnvironmentTag {environment} />
        {/if}
        {#if canFetch}<Button onclick={fetchCert} disabled={busy}>Fetch certificate</Button>{/if}
        {#if isAdmin && pin.pending}
          <Button variant="primary" aria-label="Confirm TLS certificate" onclick={() => begin('confirm')} disabled={busy}>Confirm</Button>
        {/if}
        {#if isAdmin && pin.state !== 'none'}
          <Button aria-label="Reset pin of the TLS certificate" onclick={() => begin('reset')} disabled={busy}>Reset pin</Button>
        {/if}
      </div>
    {/if}
  {/if}
  {#if busy && !open}<span class="small muted" role="status">Fetching the certificate…</span>{/if}
  {#if message}<span class="small muted" role="status">{message}</span>{/if}
  {#if error}<span class="lr-field__error" role="alert">{error}</span>{/if}
</div>

{#if open === 'confirm' && pin?.pending}
  {@const c = pin.pending}
  <Dialog title="Confirm the TLS certificate of {hostName}?" onClose={close}>
    <form class="lr-dialog__form" onsubmit={submit}>
      <p class="lr-dialog__body">
        Confirm only a certificate you checked on the device, for example on its own certificate page or console. Once pinned, the
        BMC credential below goes to the device on every connection.
      </p>
      {#if pin.pinned}
        <p class="lr-dialog__notice">
          This certificate's key replaces a different pinned key, <span class="mono-small">{pin.pinned.fingerprint}</span>. Confirm only
          if you know why the device's key changed.
        </p>
      {/if}
      {#if c.profile === 'legacy'}
        <p class="lr-dialog__notice">
          The device connected only with legacy TLS ({c.version}). Old firmware (iDRAC8, Supermicro X11) may need it; an iDRAC9, iLO 5 or
          newer should not. If this device should not need it, someone may be downgrading the connection: do not confirm.
        </p>
      {/if}
      <dl class="facts">
        <dt class="small muted">Host</dt>
        <dd><span class="lr-dialog__value">{hostName}</span> <EnvironmentTag {environment} /></dd>
        <dt class="small muted">Endpoint</dt>
        <dd class="value">{pin.kind}{pin.driver ? ` · ${pin.driver}` : ''}</dd>
        <dt class="small muted">Address</dt>
        <dd class="mono-small value">{address}</dd>
        <dt class="small muted">Key fingerprint (SPKI SHA-256)</dt>
        <dd class="mono-small value">{c.fingerprint}</dd>
        <dt class="small muted">Certificate SHA-256</dt>
        <dd class="mono-small value">{c.certSha256}</dd>
        <dt class="small muted">Key type</dt>
        <dd class="mono-small value">{c.keyType}</dd>
        <dt class="small muted">Subject</dt>
        <dd class="mono-small value">{c.subject || 'None'}</dd>
        <dt class="small muted">Issuer</dt>
        <dd class="mono-small value">{c.issuer || 'None'}</dd>
        <dt class="small muted">Valid</dt>
        <dd class="value">
          <time datetime={c.notBefore}>{day(c.notBefore)}</time> to <time datetime={c.notAfter}>{day(c.notAfter)}</time>{#if expired(c)}
            (expired; the pin, not the dates, carries the trust){/if}
        </dd>
        <dt class="small muted">TLS</dt>
        <dd class="value">
          <span class="mono-small">{c.version || 'Unknown version'}</span>, <span class="mono-small">{c.suite || 'unknown suite'}</span>
          {#if c.profile === 'legacy'}<Badge status="warn" label="Legacy TLS" />{:else}(modern){/if}
        </dd>
        <dt class="small muted">Observed</dt>
        <dd class="value">by {by(c)}, <time datetime={c.at} title={new Date(c.at).toLocaleString()}>{relativeTime(new Date(c.at))}</time></dd>
        <dt class="small muted">BMC credential profile</dt>
        <dd class="value">
          {#if pin.bmcProfile}
            <span class="lr-dialog__value">{pin.bmcProfile.name || 'Unknown profile'}</span>, username
            <span class="mono-small">{pin.bmcProfile.username || 'unknown'}</span>
          {:else}
            None set
          {/if}
        </dd>
      </dl>
      {#if formError}<p class="lr-field__error" role="alert">{formError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={close} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy || !fresh}>Confirm certificate</Button>
      </div>
    </form>
  </Dialog>
{:else if open === 'reset' && pin}
  <Dialog title="Reset the TLS certificate pin of {hostName}?" onClose={close}>
    <form class="lr-dialog__form" onsubmit={submit}>
      <p class="lr-dialog__body">
        <EnvironmentTag {environment} /> The pinned and waiting certificates of <span class="mono-small">{address}</span> are removed and open connections to it are
        closed. Nobody can connect until an admin confirms a certificate again.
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
  .tlspin {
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
</style>
