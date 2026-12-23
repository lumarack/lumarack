<!--
  Plain words for a device whose identity is new or changed: what can cause
  it, and what to do before anyone trusts it. It only explains; confirming
  stays an admin's own step.
-->
<script lang="ts">
  import type { Endpoint } from './api';

  interface Props {
    /** "host key" or "certificate". */
    what: string;
    state: string;
    /** The identity offered now, if one was read. */
    offered?: string;
    /** What was confirmed before the address or port changed. */
    former?: Endpoint['former'];
  }

  let { what, state, offered, former }: Props = $props();

  const old = $derived(former ? (former.address.includes(':') ? `[${former.address}]:${former.port}` : `${former.address}:${former.port}`) : '');
</script>

{#if state === 'changed'}
  <details>
    <summary class="small">Why did it change, and what now?</summary>
    <div class="small">
      <p>Nothing is sent to this device until an admin decides. Usual reasons:</p>
      <ul>
        <li>The device was replaced or reinstalled, or its {what} was made again.</li>
        <li>The address now belongs to another device.</li>
        <li>Rarely, but this is what the check is for: someone sits between Lumarack and the device.</li>
      </ul>
      <p>
        Ask who maintains the device whether it changed. Then compare the offered fingerprint with the one on the device itself,
        on its console or over a path you trust. Confirm only if they are equal; otherwise leave it and find out who answers.
      </p>
    </div>
  </details>
{:else if former && state !== 'pinned'}
  <p class="small">
    {#if offered && offered === former.fingerprint}
      This is the same {what} as the one confirmed at {old}: most likely the same device at its new address.
    {:else if offered}
      This is not the {what} that was confirmed at {old}. That is normal for a new device; if it should be the same one, check it before
      confirming.
    {:else}
      The {what} confirmed at {old} does not count here. Fetch the one at this address, then an admin confirms it.
    {/if}
  </p>
{/if}

<style>
  p {
    margin: 0;
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }
  summary {
    cursor: pointer;
    color: var(--ink-100);
  }
  summary:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }
  div {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-2) 0;
  }
  ul {
    margin: 0;
    padding-left: var(--space-6);
    color: var(--ink-100);
  }
</style>
