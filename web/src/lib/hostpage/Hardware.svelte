<!--
  A host's hardware in a few words, from the Redfish cache and with its age
  (R0.16). It never makes a poll happen, and what the cache does not hold is
  unknown, not healthy.
-->
<script lang="ts">
  import { onMount } from 'svelte';
  import { getApi } from '../api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import type { Snapshot } from '../redfish/api';
  import { healthStatus, healthWords, powerStatus, powerWords, stateHelp } from '../redfish/summary';
  import { attended } from '../servertools/attended';
  import { relativeTime } from '../time';
  import type { Health } from '../types';
  import { readBmcs, type Bmc } from './bmc-endpoints.svelte';
  import type { HostPage } from './host-pages.svelte';

  let { page, visible }: { page: HostPage; visible: boolean } = $props();
  const api = getApi();

  let list = $state.raw<Bmc[] | null>(null);
  let error = $state('');
  let gone = false;

  async function load() {
    const res = await readBmcs(api, page.workspace, page.hostId);
    if (gone) return;
    error = res.error;
    list = res.error ? list : res.list.filter((b) => b.endpoint.kind === 'bmc');
  }

  onMount(() => {
    void load();
    // As the detail panel does: the cache changes in the background.
    const timer = setInterval(() => visible && attended() && void load(), 60_000);
    return () => {
      gone = true;
      clearInterval(timer);
    };
  });

  const order: Health[] = ['critical', 'warning', 'unknown', 'ok'];
  const worst = (hs: Health[]): Health => order.find((h) => hs.includes(h)) ?? 'unknown';

  /** Temperature and fans, each by its worst sensor. */
  function parts(s: Snapshot) {
    const temps = s.chassis.flatMap((c) => c.temperatures);
    const fans = s.chassis.flatMap((c) => c.fans);
    const hottest = temps.filter((t) => t.value !== null && t.units === 'Cel').reduce<number | null>((m, t) => (m === null || t.value! > m ? t.value : m), null);
    return [
      ...(temps.length ? [{ name: 'Temperature', health: worst(temps.map((t) => t.health)), more: hottest === null ? '' : `, up to ${hottest} °C` }] : []),
      ...(fans.length ? [{ name: 'Fans', health: worst(fans.map((f) => f.health)), more: '' }] : []),
    ];
  }
</script>

{#if error}
  <p class="lr-field__error" role="alert">{error}</p>
{:else if !list}
  <p class="small muted" role="status">Reading the last known state…</p>
{:else if list.length === 0}
  <p class="small muted">
    This host has no management card (BMC) in Lumarack. With one, its power, temperature and fans are shown here, also while the system is down.
  </p>
{:else}
  {#each list as b (b.endpoint.id)}
    <div class="bmc">
      {#if list.length > 1}<p class="mono-small">{b.endpoint.address}</p>{/if}
      {#if b.error}
        <p class="lr-field__error" role="alert">{b.error}</p>
      {:else if !b.status?.snapshot}
        <Badge status="unknown" label="Unknown" />
        <p class="small muted">{b.status ? stateHelp[b.status.state] || 'Not collected yet.' : 'Not collected yet.'}</p>
      {:else}
        {@const s = b.status.snapshot}
        <div class="row">
          {#each s.systems as x (x.id)}
            <Badge status={powerStatus[x.power]} label="Power: {powerWords[x.power].toLowerCase()}" />
            <Badge status={healthStatus[x.healthRollup]} label="Health: {healthWords[x.healthRollup].toLowerCase()}" />
          {/each}
          {#each parts(s) as p (p.name)}
            <Badge status={healthStatus[p.health]} label="{p.name}: {healthWords[p.health].toLowerCase()}{p.more}" />
          {/each}
        </div>
        <p class="small muted">
          From the management card, read {b.status.collectedAt ? relativeTime(b.status.collectedAt) : 'at an unknown time'}.
          {#if b.status.stale || b.status.state !== 'ok'}This is old: {stateHelp[b.status.state] || 'the last polls failed.'}{/if}
        </p>
      {/if}
    </div>
  {/each}
{/if}
<div><Button onclick={() => (page.section = 'bmc')}>Open BMC section</Button></div>

<style>
  .bmc {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-2);
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .muted {
    color: var(--ink-200);
  }

  p {
    margin: 0;
  }
</style>
