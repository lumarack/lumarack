<!--
  One host in a table. Render it inside a <tbody>; when rows are selectable the
  table needs role="grid" so aria-selected is valid.
-->
<script lang="ts">
  import { relativeTime } from '../time';
  import type { Health, HostSummary, PowerState, Status } from '../types';
  import Badge from './Badge.svelte';
  import EnvironmentTag from './EnvironmentTag.svelte';

  interface Props {
    host: HostSummary;
    selected?: boolean;
    /** The current time; injectable for tests. */
    now?: Date;
  }

  let { host, selected = false, now = new Date() }: Props = $props();

  const power: Record<PowerState, { status: Status; label: string }> = {
    on: { status: 'ok', label: 'On' },
    off: { status: 'unknown', label: 'Off' },
    poweringOn: { status: 'unknown', label: 'Turning on' },
    poweringOff: { status: 'unknown', label: 'Turning off' },
    paused: { status: 'warn', label: 'Paused' },
    unknown: { status: 'unknown', label: 'Unknown' },
  };

  const health: Record<Health, { status: Status; label: string }> = {
    ok: { status: 'ok', label: 'Healthy' },
    warning: { status: 'warn', label: 'Warning' },
    critical: { status: 'crit', label: 'Critical' },
    unknown: { status: 'unknown', label: 'Unknown' },
  };

  const polled = $derived(host.polledAt ? `Polled ${relativeTime(host.polledAt, now)}` : 'Not polled yet');
</script>

<tr class="lr-hostrow" aria-selected={selected ? 'true' : 'false'}>
  <td class="lr-hostrow__name">{host.name}</td>
  <td class="lr-hostrow__addr">{host.address}</td>
  <td><EnvironmentTag environment={host.environment} /></td>
  <td><Badge {...power[host.power]} /></td>
  <td><Badge {...health[host.health]} /></td>
  <td class="lr-hostrow__meta">{polled}</td>
</tr>
