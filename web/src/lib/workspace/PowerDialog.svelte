<!--
  Confirms a Redfish power action (T5.2c, T50): it names the host, its
  environment, the endpoint and the System, says what the action does and
  what the BMC last reported. ForceOff, and the off and restart actions on
  prod, need the host's name typed exactly. Errors stay in the dialog, in
  our own words; a second request while one is pending is impossible.
-->
<script lang="ts">
  import type { ApiResult } from '../api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import type { ResetType } from '../redfish/api';
  import { alreadyThere, needsTypedName, powerErrorText, resetEffect, resetLabel } from '../redfish/power';
  import { powerWords } from '../redfish/summary';
  import { relativeTime } from '../time';
  import type { Environment, PowerState } from '../types';

  interface Props {
    hostName: string;
    environment: Environment | null;
    address: string;
    systemId: string;
    type: ResetType;
    /** The last power state in the cache and when it was read; never updated here. */
    power: PowerState;
    collectedAt: Date | null;
    stale: boolean;
    /** Sends the action; the dialog shows its errors. */
    send: () => Promise<ApiResult<unknown>>;
    /** The BMC took the action. */
    onSent: () => void;
    /** The BMC no longer offers the action: read the endpoint again. */
    onNotAllowed: () => void;
    onClose: () => void;
  }

  let { hostName, environment, address, systemId, type, power, collectedAt, stale, send, onSent, onNotAllowed, onClose }: Props = $props();

  let typed = $state('');
  let pending = $state(false);
  let error = $state('');

  const label = $derived(resetLabel[type]);
  const typedNeeded = $derived(needsTypedName(type, environment));
  // Exact and case-sensitive: "DB-01" does not confirm "db-01".
  // An empty name never confirms.
  const confirmed = $derived(!typedNeeded || (hostName !== '' && typed === hostName));
  const reported = $derived(
    collectedAt ? `Last reported ${powerWords[power]}, ${relativeTime(collectedAt, new Date())}` : 'No power state reported yet',
  );

  function close() {
    if (!pending) onClose();
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (pending || !confirmed) return;
    pending = true;
    error = '';
    const res = await send();
    pending = false;
    if (res.ok) {
      onSent();
      return;
    }
    error = powerErrorText(res);
    if (res.code === 'not_allowed') onNotAllowed();
  }
</script>

<Dialog title="{label} {hostName}?" onClose={close}>
  <form class="lr-dialog__form" onsubmit={submit}>
    <dl class="facts">
      <dt class="label">Host</dt>
      <dd><span class="mono-small lr-dialog__value">{hostName}</span> <EnvironmentTag {environment} /></dd>
      <dt class="label">Endpoint</dt>
      <dd class="mono-small">{address}</dd>
      <dt class="label">System</dt>
      <dd class="mono-small">{systemId}</dd>
    </dl>
    <p class="lr-dialog__body">{resetEffect[type]}</p>
    <p class="lr-dialog__body">{reported}{#if stale}{' '}<Badge status="unknown" label="Stale" />{/if}</p>
    {#if alreadyThere(type, power)}
      <p class="lr-dialog__notice">The BMC already reports this server as {powerWords[power]}. You can still send the action.</p>
    {/if}
    {#if typedNeeded}
      <Input
        label="Type the host name to confirm"
        help="Type {hostName} exactly."
        mono
        autocomplete="off"
        spellcheck={false}
        bind:value={typed}
      />
    {/if}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={close} disabled={pending}>Cancel</Button>
      <Button type="submit" variant={type === 'On' ? 'primary' : 'danger'} disabled={pending || !confirmed}>{label}</Button>
    </div>
  </form>
</Dialog>

<style>
  .facts {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: var(--space-1) var(--space-3);
    margin: 0;
    align-items: baseline;
  }

  .facts dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
</style>
