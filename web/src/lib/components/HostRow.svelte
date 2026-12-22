<!--
  One host in a table: name, environment, Redfish power, health, alerts,
  collection state and last poll. Render it inside a <tbody>. With onSelect
  the name is a button that selects the host; the current host is marked
  with aria-current. Every value is rendered as text.
-->
<script lang="ts">
  import { healthStatus, healthWords, powerStatus, powerWords, stateShort, stateStatus } from '../redfish/summary';
  import { relativeTime } from '../time';
  import type { HostSummary } from '../types';
  import Badge from './Badge.svelte';
  import EnvironmentTag from './EnvironmentTag.svelte';
  import HostIcon from '../workspace/HostIcon.svelte';

  interface Props {
    host: HostSummary;
    /** Marks the host the detail panel shows. */
    current?: boolean;
    onSelect?: (host: HostSummary) => void;
    /** Whether the host is chosen for editing; only with onCheck. */
    checked?: boolean;
    /** Adds a checkbox cell; range is a Shift click. */
    onCheck?: (host: HostSummary, range: boolean) => void;
    /** The current time; injectable for tests. */
    now?: Date;
  }

  let { host, current = false, onSelect, checked = false, onCheck, now = new Date() }: Props = $props();

  const bmc = $derived(host.bmc);
  const stateLabel = $derived(bmc ? (bmc.state === 'ok' ? 'OK' : stateShort[bmc.state][0].toUpperCase() + stateShort[bmc.state].slice(1)) : '');
  const polled = $derived(bmc?.collectedAt ? relativeTime(bmc.collectedAt, now) : 'Never');
</script>

<tr class="lr-hostrow" aria-current={current ? 'true' : undefined}>
  {#if onCheck}
    <td>
      <input
        type="checkbox"
        aria-label="Choose {host.name}"
        {checked}
        onclick={(e) => {
          const box = e.currentTarget;
          onCheck(host, e.shiftKey);
          box.checked = checked;
        }}
      />
    </td>
  {/if}
  <td>
    <span class="lr-hostrow__host">
      <HostIcon icon={host.icon} detected={host.detectedIcon} />
      {#if onSelect}
        <button type="button" class="lr-hostrow__name lr-hostrow__pick" title={host.name} onclick={() => onSelect(host)}>{host.name}</button>
      {:else}
        <span class="lr-hostrow__name" title={host.name}>{host.name}</span>
      {/if}
      <EnvironmentTag environment={host.environment} />
      {#if bmc && bmc.endpoints > 1}<span class="lr-hostrow__meta">{bmc.endpoints} BMCs</span>{/if}
    </span>
  </td>
  {#if host.address !== undefined}<td class="lr-hostrow__addr">{host.address}</td>{/if}
  {#if bmc}
    <td><Badge status={powerStatus[bmc.power]} label={powerWords[bmc.power]} /></td>
    <td><Badge status={healthStatus[bmc.health]} label={healthWords[bmc.health]} /></td>
    <td class="lr-hostrow__num">{bmc.alerts}</td>
    <td><Badge status={stateStatus(bmc.state)} label={stateLabel} /></td>
    <td class="lr-hostrow__meta">
      {polled}{#if bmc.stale && bmc.collectedAt}{' '}<Badge status="warn" label="stale" />{/if}
    </td>
  {:else}
    <td class="lr-hostrow__meta" colspan="5">No BMC</td>
  {/if}
</tr>
