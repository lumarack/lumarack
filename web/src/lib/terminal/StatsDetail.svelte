<!--
  The statistics bar's detail view (R0.12): every statistic of the host with
  a larger graph over the history the pane already keeps, and the choice of
  what the bar shows. It asks the server for nothing.
-->
<script lang="ts">
  import Dialog from '../components/Dialog.svelte';
  import HistoryGraph from './HistoryGraph.svelte';
  import LevelMark from './LevelMark.svelte';
  import { statIcons } from './stat-icons';
  import { levelOf, percent, rateText, sizeText, statKeys, statNames, uptimeText, type HostStats, type StatKey } from './stats';

  interface Props {
    hostName: string;
    stats: HostStats;
    history: HostStats[];
    /** The hardware line, as the bar words it; '' when there is none. */
    hardware: string;
    hidden: StatKey[];
    onHidden: (hidden: StatKey[]) => void;
    onClose: () => void;
  }

  let { hostName, stats, history, hardware, hidden, onHidden, onClose }: Props = $props();

  const whole = (v: number) => `${v.toFixed(0)}%`;
  const una = 'unavailable';
  const cpu = $derived(history.map((s) => s.cpu));
  const share = (key: 'mem' | 'swap' | 'disk') => history.map((s) => (s[key] ? percent(s[key]) : null));
  const load = $derived(history.map((s) => s.load?.[0] ?? null));
  const rx = $derived(history.map((s) => s.rx));
  const tx = $derived(history.map((s) => s.tx));
  /** Both directions on one scale, so their heights compare. */
  const net = $derived(Math.max(1, ...rx.map((v) => v ?? 0), ...tx.map((v) => v ?? 0)));
  const sized = (p: { used: number; total: number } | null) => (p ? `${sizeText(p.used)} of ${sizeText(p.total)}` : una);

  function show(key: StatKey, on: boolean) {
    onHidden(statKeys.filter((k) => (k === key ? !on : hidden.includes(k))));
  }
</script>

{#snippet head(key: StatKey, value: string)}
  {@const Icon = statIcons[key]}
  <h3 class="body-strong"><Icon size={16} aria-hidden="true" />{statNames[key]}<span class="value">{value}</span>
    {#if key === 'cpu' && stats.cpu !== null}<LevelMark level={levelOf('cpu', stats.cpu)} />{/if}
    {#if key === 'memory' && stats.mem}<LevelMark level={levelOf('memory', percent(stats.mem))} />{/if}
    {#if key === 'swap' && stats.swap}<LevelMark level={levelOf('swap', percent(stats.swap))} />{/if}
    {#if key === 'disk' && stats.disk}<LevelMark level={levelOf('disk', percent(stats.disk))} />{/if}
  </h3>
{/snippet}

<Dialog title="Statistics of {hostName}" wide {onClose}>
  <!-- Saved as they are ticked, so nothing here counts as unsaved input. -->
  <fieldset data-transient>
    <legend class="lr-field__label">Shown in the bar</legend>
    {#each statKeys as key (key)}
      <label class="body">
        <input type="checkbox" checked={!hidden.includes(key)} onchange={(e) => show(key, e.currentTarget.checked)} />
        {statNames[key]}
      </label>
    {/each}
  </fieldset>
  <section aria-label="CPU">
    {@render head('cpu', stats.cpu === null ? una : whole(stats.cpu))}
    <HistoryGraph what="CPU" values={cpu} max={100} text={whole} />
  </section>
  <section aria-label="Memory">
    {@render head('memory', stats.mem ? `${sized(stats.mem)}, ${percent(stats.mem)}%` : una)}
    <HistoryGraph what="Memory in use" values={share('mem')} max={100} text={whole} />
  </section>
  {#if stats.swap && stats.swap.total > 0}
    <section aria-label="Swap">
      {@render head('swap', `${sized(stats.swap)}, ${percent(stats.swap)}%`)}
      <HistoryGraph what="Swap in use" values={share('swap')} max={100} text={whole} />
    </section>
  {/if}
  <section aria-label="Disk">
    {@render head('disk', stats.disk ? `/ ${sized(stats.disk)}, ${percent(stats.disk)}%` : una)}
    <HistoryGraph what="Disk / in use" values={share('disk')} max={100} text={whole} />
  </section>
  <section aria-label="Load">
    {@render head('load', stats.load ? `${stats.load.map((l) => l.toFixed(2)).join(' ')} (1, 5 and 15 min)` : una)}
    <HistoryGraph what="Load over 1 minute" values={load} text={(v) => v.toFixed(2)} />
  </section>
  <section aria-label="Network">
    {@render head('network', '')}
    <p class="small">Received: {stats.rx === null ? una : rateText(stats.rx)}</p>
    <HistoryGraph what="Received" values={rx} max={net} text={rateText} />
    <p class="small">Sent: {stats.tx === null ? una : rateText(stats.tx)}</p>
    <HistoryGraph what="Sent" values={tx} max={net} text={rateText} />
  </section>
  <section aria-label="Uptime">
    {@render head('uptime', stats.uptime === null ? una : uptimeText(stats.uptime))}
  </section>
  {#if hardware}
    <section aria-label="Hardware">
      {@render head('hardware', hardware)}
    </section>
  {/if}
</Dialog>

<style>
  section {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  h3,
  p {
    margin: 0;
  }

  h3 {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }

  .value {
    font-weight: 400;
    font-variant-numeric: tabular-nums;
  }

  fieldset {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2) var(--space-4);
    margin: 0;
    padding: 0;
    border: 0;
  }

  legend {
    margin-bottom: var(--space-2);
  }

  label {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
  }
</style>
