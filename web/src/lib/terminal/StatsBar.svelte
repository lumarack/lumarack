<!--
  The host statistics bar (T9.1, R0.12): one compact line for the focused
  pane's host, with its environment word, a group each for CPU, memory, swap,
  disk, load, uptime and network rates from the pane's own terminal, and a
  hardware group from the Redfish cache. Clicking the values opens the detail
  view. Compact (the default) is one line at any width; comfortable has
  bordered groups, graphs and may wrap. A narrow bar drops the least
  important groups first; one that is high or critical leaves last. Every value is a number the client checked again, shown as
  text; anything else reads "unavailable". The bar never makes a BMC poll
  or an SSH command happen by itself: the terminal's server decides.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import ArrowDownToLine from '@lucide/svelte/icons/arrow-down-to-line';
  import ArrowUpToLine from '@lucide/svelte/icons/arrow-up-to-line';
  import Activity from '@lucide/svelte/icons/activity';
  import ArrowDown from '@lucide/svelte/icons/arrow-down';
  import ArrowUp from '@lucide/svelte/icons/arrow-up';
  import FoldVertical from '@lucide/svelte/icons/fold-vertical';
  import UnfoldVertical from '@lucide/svelte/icons/unfold-vertical';
  import { getApi } from '../api';
  import Badge from '../components/Badge.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { getEndpointStatus, type EndpointStatus } from '../redfish/api';
  import { healthStatus, healthWords, powerStatus, powerWords } from '../redfish/summary';
  import { relativeTime } from '../time';
  import { getHost } from '../workspace/api';
  import type { TerminalSession } from './session.svelte';
  import LevelMark from './LevelMark.svelte';
  import Meter from './Meter.svelte';
  import Sparkline from './Sparkline.svelte';
  import { statIcons } from './stat-icons';
  import StatsDetail from './StatsDetail.svelte';
  import { statsSize } from './stats-size.svelte';
  import { historyText, levelOf, loadHidden, percent, rateText, saveHidden, sizeText, stateTexts, statNames, uptimeText, type Hardware, type Level, type Place, type StatKey } from './stats';
  import type { Pane } from './tabs.svelte';

  interface Props {
    /** The focused terminal pane, or null when the front tab has none. */
    pane: Pane | null;
    session: TerminalSession | null;
    on: boolean;
    place: Place;
    onToggle: () => void;
    onPlace: () => void;
  }

  let { pane, session, on, place, onToggle, onPlace }: Props = $props();

  const api = getApi();
  /** The Redfish cache changes in the background; the chip reads it this often. */
  const HARDWARE_MS = 60_000;

  let hardware = $state<Hardware | null>(null);
  let now = $state(new Date());

  /** The hottest reading in °C over every chassis, null when none. */
  function hardwareOf(s: EndpointStatus): Hardware | null {
    const snap = s.snapshot;
    if (!snap || snap.systems.length === 0) return null;
    const sys = snap.systems[0];
    let hottest: number | null = null;
    for (const c of snap.chassis) {
      for (const r of c.temperatures) {
        if (r.units === 'Cel' && r.value !== null && Number.isFinite(r.value) && r.value > -100 && r.value < 300) {
          hottest = hottest === null ? r.value : Math.max(hottest, r.value);
        }
      }
    }
    return { power: sys.power, health: sys.healthRollup, hottest, collectedAt: s.collectedAt };
  }

  // The chip: the host's first BMC endpoint's cached status, read again
  // every minute while the bar shows this host.
  $effect(() => {
    const p = pane;
    hardware = null;
    if (!p) return;
    let gone = false;
    let timer: ReturnType<typeof setInterval> | undefined;
    (async () => {
      const host = await getHost(api, p.workspace, p.hostId);
      if (gone || !host.ok) return;
      const bmc = host.data.endpoints.find((e) => e.kind === 'bmc');
      if (!bmc) return;
      const read = async () => {
        const res = await getEndpointStatus(api, p.workspace, p.hostId, bmc.id);
        if (gone) return;
        hardware = res.ok ? hardwareOf(res.data) : null;
        now = new Date();
      };
      await read();
      if (!gone) timer = setInterval(() => void read(), HARDWARE_MS);
    })().catch(() => {
      hardware = null;
    });
    return () => {
      gone = true;
      if (timer) clearInterval(timer);
    };
  });

  const st = $derived(session?.stats ?? null);
  const waiting = $derived(!st && !session?.statsState);
  const history = $derived(session?.history ?? []);
  const cpu = $derived(history.map((s) => s.cpu));
  const mem = $derived(history.map((s) => (s.mem ? percent(s.mem) : null)));
  const rx = $derived(history.map((s) => s.rx));
  const tx = $derived(history.map((s) => s.tx));
  /** Both directions on one scale, so their heights compare. */
  const net = $derived(Math.max(1, ...rx.map((v) => v ?? 0), ...tx.map((v) => v ?? 0)));
  const whole = (v: number) => `${v.toFixed(0)}%`;
  const una = 'unavailable';

  let hidden = $state<StatKey[]>(loadHidden());
  function setHidden(next: StatKey[]) {
    hidden = next;
    saveHidden(next);
  }
  const shows = (key: StatKey) => !hidden.includes(key);
  let detail = $state(false);
  const compact = $derived(statsSize.value === 'compact');
  const live = $derived(!!pane && on && !session?.statsState && !!st);
  // The view ends with what it shows.
  $effect(() => {
    if (!live) detail = false;
  });

  const hardwareText = $derived(
    hardware
      ? [powerWords[hardware.power], healthWords[hardware.health], hardware.hottest === null ? '' : `${Math.round(hardware.hottest)} °C`]
          .filter(Boolean)
          .join(', ')
      : '',
  );
</script>

{#snippet group(key: StatKey, content: Snippet, level: Level)}
  {@const Icon = statIcons[key]}
  <span class="stat stat--{key}" class:alert={level !== 'ok'} role="group" aria-label={statNames[key]}>
    <Icon size={16} aria-hidden="true" />
    {@render content()}
  </span>
{/snippet}

<section class="bar bar--{place}" class:compact aria-label="Host statistics{pane ? ` for ${pane.hostName}` : ''}">
  {#if pane}
    <span class="host label">{pane.hostName}</span>
    <EnvironmentTag environment={pane.environment} />
  {/if}
  <div class="values">
    {#if !pane}
      <span class="muted msg">No terminal in focus.</span>
    {:else if !on}
      <span class="muted msg">Statistics are hidden.</span>
    {:else if session?.statsState}
      <span class="muted msg" role="status">{stateTexts[session.statsState]}</span>
    {:else if waiting}
      <span class="muted msg" role="status">Waiting for statistics…</span>
    {:else if st}
      {#if shows('cpu')}
        {@const level = st.cpu === null ? 'ok' : levelOf('cpu', st.cpu)}
        {#snippet cpuGroup()}
          <span class="name">CPU</span>
          {#if st!.cpu !== null}
            <span class="num">{st!.cpu.toFixed(0)}%</span>
            <Meter value={st!.cpu} {level} label="CPU {st!.cpu}%" />
            <LevelMark {level} />
            <Sparkline max={100} values={cpu} label={historyText('CPU', cpu, whole)} />
          {:else}<span class="num">…</span>{/if}
        {/snippet}
        {@render group('cpu', cpuGroup, level)}
      {/if}
      {#if shows('memory')}
        {@const level = st.mem ? levelOf('memory', percent(st.mem)) : 'ok'}
        {#snippet memGroup()}
          <span class="name">Mem</span>
          <span class="num sizes">{st!.mem ? `${sizeText(st!.mem.used)} / ${sizeText(st!.mem.total)}` : una}</span>
          {#if st!.mem}<span class="num share" aria-hidden="true">{percent(st!.mem)}%</span>{/if}
          {#if st!.mem}
            <Meter value={percent(st!.mem)} {level} label="Memory {percent(st!.mem)}%" />
            <LevelMark {level} />
            <Sparkline max={100} values={mem} label={historyText('Memory in use', mem, whole)} />
          {/if}
        {/snippet}
        {@render group('memory', memGroup, level)}
      {/if}
      {#if shows('swap') && st.swap && st.swap.total > 0}
        {@const level = levelOf('swap', percent(st.swap))}
        {#snippet swapGroup()}
          <span class="name">Swap</span>
          <span class="num">{percent(st!.swap!)}%</span>
          <Meter value={percent(st!.swap!)} {level} label="Swap {percent(st!.swap!)}%" />
          <LevelMark {level} />
        {/snippet}
        {@render group('swap', swapGroup, level)}
      {/if}
      {#if shows('disk')}
        {@const level = st.disk ? levelOf('disk', percent(st.disk)) : 'ok'}
        {#snippet diskGroup()}
          <span class="name">Disk /</span>
          <span class="num">{st!.disk ? `${percent(st!.disk)}%` : una}</span>
          {#if st!.disk}
            <Meter value={percent(st!.disk)} {level} label="Disk / {percent(st!.disk)}%" />
            <LevelMark {level} />
          {/if}
        {/snippet}
        {@render group('disk', diskGroup, level)}
      {/if}
      {#if shows('load')}
        {#snippet loadGroup()}
          <span class="name">Load</span>
          <span class="num">{st!.load ? st!.load.map((l) => l.toFixed(2)).join(' ') : una}</span>
        {/snippet}
        {@render group('load', loadGroup, 'ok')}
      {/if}
      {#if shows('uptime')}
        {#snippet upGroup()}
          <span class="name">Up</span>
          <span class="num">{st!.uptime !== null ? uptimeText(st!.uptime) : una}</span>
        {/snippet}
        {@render group('uptime', upGroup, 'ok')}
      {/if}
      {#if shows('network')}
        {#snippet netGroup()}
          <span class="dir" title="Received">
            <ArrowDown size={14} aria-hidden="true" /><span class="lr-visually-hidden">Received</span>
            <span class="num rate">{st!.rx !== null ? rateText(st!.rx) : '…'}</span>
            <Sparkline max={net} values={rx} label={historyText('Received', rx, rateText)} />
          </span>
          <span class="dir" title="Sent">
            <ArrowUp size={14} aria-hidden="true" /><span class="lr-visually-hidden">Sent</span>
            <span class="num rate">{st!.tx !== null ? rateText(st!.tx) : '…'}</span>
            <Sparkline max={net} values={tx} label={historyText('Sent', tx, rateText)} />
          </span>
        {/snippet}
        {@render group('network', netGroup, 'ok')}
      {/if}
    {/if}
    {#if pane && hardware && shows('hardware')}
      {#snippet hardwareGroup()}
        <span class="chip small" title={hardware!.collectedAt ? `From the Redfish cache, ${relativeTime(hardware!.collectedAt, now)}` : 'From the Redfish cache'}>
          <Badge status={powerStatus[hardware!.power]} label={powerWords[hardware!.power]} />
          <Badge status={healthStatus[hardware!.health]} label={healthWords[hardware!.health]} />
          {#if hardware!.hottest !== null}<span class="num">{Math.round(hardware!.hottest)} °C</span>{/if}
          {#if hardware!.collectedAt}<span class="muted">{relativeTime(hardware!.collectedAt, now)}</span>{/if}
        </span>
      {/snippet}
      {@render group('hardware', hardwareGroup, hardware.health === 'ok' || hardware.health === 'unknown' ? 'ok' : 'warn')}
    {/if}
    {#if live}
      <!-- Lies over the values, so a click anywhere on them opens the details and they stay readable as text. -->
      <button
        type="button"
        class="open"
        aria-haspopup="dialog"
        aria-label="Show statistics details for {pane!.hostName}"
        title="Show details"
        onclick={() => (detail = true)}
      ></button>
    {/if}
  </div>
  <span class="actions">
    <button
      type="button"
      class="act"
      aria-pressed={on}
      aria-label={on ? 'Hide host statistics' : 'Show host statistics'}
      title={on ? 'Hide statistics' : 'Show statistics'}
      onclick={onToggle}
    >
      <Activity size={14} aria-hidden="true" />
    </button>
    {#if on}
      <button
        type="button"
        class="act"
        aria-label={compact ? 'Make the statistics bar larger' : 'Make the statistics bar one compact line'}
        title={compact ? 'Larger, with graphs' : 'Compact, one line'}
        onclick={() => statsSize.set(compact ? 'comfortable' : 'compact')}
      >
        {#if compact}<UnfoldVertical size={14} aria-hidden="true" />{:else}<FoldVertical size={14} aria-hidden="true" />{/if}
      </button>
    {/if}
    <button
      type="button"
      class="act"
      aria-label={place === 'bottom' ? 'Move the statistics bar to the top' : 'Move the statistics bar to the bottom'}
      title={place === 'bottom' ? 'Move to top' : 'Move to bottom'}
      onclick={onPlace}
    >
      {#if place === 'bottom'}<ArrowUpToLine size={14} aria-hidden="true" />{:else}<ArrowDownToLine size={14} aria-hidden="true" />{/if}
    </button>
  </span>
</section>

{#if detail && live}
  <StatsDetail
    hostName={pane!.hostName}
    stats={st!}
    {history}
    hardware={hardwareText}
    {hidden}
    onHidden={setHidden}
    onClose={() => (detail = false)}
  />
{/if}

<style>
  .bar {
    container-type: inline-size;
    display: flex;
    /* A crowded column squeezes the terminal, never the bar over its neighbours. */
    flex: none;
    align-items: center;
    gap: var(--space-2);
    padding: var(--space-1) var(--space-2);
    background: var(--bg-100);
    color: var(--ink-100);
  }

  .bar--bottom {
    border-top: 1px solid var(--border-100);
  }

  .bar--top {
    border-bottom: 1px solid var(--border-100);
  }

  .host {
    flex: none;
    max-width: 12rem;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  /* Groups wrap to a second line rather than being cut. */
  .values {
    position: relative;
    display: flex;
    flex: 1 1 auto;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-1) var(--space-2);
    min-width: 0;
  }

  .stat {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    padding: var(--space-1) var(--space-2);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-md);
    background: var(--bg-000);
    white-space: nowrap;
    font-size: 14px;
    line-height: 20px;
  }

  .stat > :global(svg) {
    flex: none;
  }

  .stat > :global(svg:not(.meter):not(.spark)),
  .name,
  .dir > :global(svg:not(.spark)) {
    color: var(--ink-200);
  }

  .num {
    font-variant-numeric: tabular-nums;
    font-weight: 600;
  }

  /* The memory's share stands in for its sizes in the narrowest bar. */
  .share {
    display: none;
  }

  /* A rate changes its length often: it keeps its room. */
  .rate {
    min-width: 9ch;
  }

  .dir,
  .chip {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
  }

  .open {
    position: absolute;
    inset: 0;
    border: 0;
    padding: 0;
    background: none;
    cursor: pointer;
    border-radius: var(--radius-md);
  }

  .open:hover {
    outline: 1px solid var(--border-200);
  }

  .open:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .muted {
    color: var(--ink-200);
  }

  .msg {
    font-size: 12px;
    line-height: 16px;
  }

  .actions {
    display: inline-flex;
    flex: none;
    margin-left: auto;
  }

  .act {
    display: inline-flex;
    padding: var(--space-1);
    border: none;
    background: none;
    color: var(--ink-200);
    cursor: pointer;
    border-radius: var(--radius-md);
  }

  .act:hover {
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .act[aria-pressed='true'] {
    color: var(--accent);
  }

  .act:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  /*
   * A narrower bar drops the least important first: graphs, then uptime,
   * swap, load, hardware and the network. A high or critical group stays.
   */
  @container (max-width: 80rem) {
    .values :global(.spark) {
      display: none;
    }
  }

  @container (max-width: 56rem) {
    .stat--uptime:not(.alert),
    .stat--swap:not(.alert) {
      display: none;
    }
  }

  @container (max-width: 46rem) {
    .stat--load:not(.alert),
    .stat--hardware:not(.alert) {
      display: none;
    }
  }

  @container (max-width: 36rem) {
    .stat--network:not(.alert),
    .values :global(.meter) {
      display: none;
    }
  }

  /*
   * The narrowest keeps icon and number; the names, and the host's (which the
   * pane above shows), stay for screen readers. The environment stays.
   */
  @container (max-width: 28rem) {
    .host,
    .name {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip-path: inset(50%);
    }

    /* One row, so the terminal keeps its height. What is high comes first. */
    .values {
      flex-wrap: nowrap;
      overflow: hidden;
    }

    .stat {
      gap: var(--space-1);
      padding: var(--space-1);
    }

    .stat.alert {
      order: -1;
    }

    .sizes {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip-path: inset(50%);
    }

    .share {
      display: inline;
    }
  }

  /*
   * Compact: always one line. The groups stand in order of importance, what
   * is high first, and those that would wrap fall below the line's fixed
   * height, where they are not drawn. The detail view has them all.
   */
  .compact {
    padding-block: 0;
  }

  .compact .values {
    --line: 1.5rem;
    flex-wrap: wrap;
    height: var(--line);
    gap: 0 var(--space-3);
    overflow: hidden;
  }

  .compact .stat {
    height: var(--line);
    gap: var(--space-1);
    padding: 0;
    border: 0;
    background: none;
    font-size: 12px;
    line-height: 16px;
  }

  .compact .msg {
    line-height: var(--line);
  }

  .compact .stat > :global(svg:not(.meter)) {
    width: 14px;
    height: 14px;
  }

  .compact .values :global(.spark) {
    display: none;
  }

  .compact .values :global(.meter) {
    width: 2.5rem;
    height: var(--space-1);
  }

  .compact .rate {
    min-width: 7ch;
  }

  /* In less room numbers go before meters. */
  @container (max-width: 60rem) {
    .compact .values {
      column-gap: var(--space-2);
    }

    .compact .values :global(.meter) {
      display: none;
    }
  }

  .compact .stat--disk {
    order: 1;
  }

  .compact .stat--network {
    order: 2;
  }

  .compact .stat--load {
    order: 3;
  }

  .compact .stat--hardware {
    order: 4;
  }

  .compact .stat--swap {
    order: 5;
  }

  .compact .stat--uptime {
    order: 6;
  }

  .compact .stat.alert {
    order: -1;
  }

  .compact .act {
    padding-block: 0;
    align-items: center;
  }
</style>
