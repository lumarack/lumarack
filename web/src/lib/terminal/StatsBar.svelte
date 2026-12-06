<!--
  The host statistics bar (T9.1): one compact line for the focused pane's
  host, with its environment word, CPU, memory, disk, load, uptime and
  network rates from the pane's own terminal, and a hardware chip from the
  Redfish cache. Every value is a number the client checked again, shown as
  text; anything else reads "unavailable". The bar never makes a BMC poll
  or an SSH command happen by itself: the terminal's server decides.
-->
<script lang="ts">
  import ArrowDownToLine from '@lucide/svelte/icons/arrow-down-to-line';
  import ArrowUpToLine from '@lucide/svelte/icons/arrow-up-to-line';
  import Activity from '@lucide/svelte/icons/activity';
  import { getApi } from '../api';
  import Badge from '../components/Badge.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { getEndpointStatus, type EndpointStatus } from '../redfish/api';
  import { healthStatus, healthWords, powerStatus, powerWords } from '../redfish/summary';
  import { relativeTime } from '../time';
  import { getHost } from '../workspace/api';
  import type { TerminalSession } from './session.svelte';
  import { percent, rateText, sizeText, stateTexts, uptimeText, type Hardware, type Place } from './stats';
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
  const una = 'unavailable';
</script>

<section class="bar bar--{place}" aria-label="Host statistics{pane ? ` for ${pane.hostName}` : ''}">
  {#if pane}
    <span class="host label">{pane.hostName}</span>
    <EnvironmentTag environment={pane.environment} />
  {/if}
  <span class="values mono-small">
    {#if !pane}
      <span class="muted msg">No terminal in focus.</span>
    {:else if !on}
      <span class="muted msg">Statistics are hidden on this device.</span>
    {:else if session?.statsState}
      <span class="muted msg" role="status">{stateTexts[session.statsState]}</span>
    {:else if waiting}
      <span class="muted msg" role="status">Waiting for statistics…</span>
    {:else if st}
      <span class="item">
        CPU
        {#if st.cpu !== null}
          <meter min="0" max="100" low={70} high={90} optimum={0} value={st.cpu} aria-label="CPU {st.cpu}%"></meter>
          {st.cpu.toFixed(0)}%
        {:else}…{/if}
      </span>
      <span class="item" title={st.mem ? `${sizeText(st.mem.used)} of ${sizeText(st.mem.total)}` : undefined}>
        Mem {st.mem ? `${sizeText(st.mem.used)} / ${sizeText(st.mem.total)}` : una}
      </span>
      {#if st.swap && st.swap.total > 0}
        <span class="item">Swap {percent(st.swap)}%</span>
      {/if}
      <span class="item" title={st.disk ? `/ ${sizeText(st.disk.used)} of ${sizeText(st.disk.total)}` : undefined}>
        Disk / {st.disk ? `${percent(st.disk)}%` : una}
      </span>
      <span class="item">Load {st.load ? st.load.map((l) => l.toFixed(2)).join(' ') : una}</span>
      <span class="item">Up {st.uptime !== null ? uptimeText(st.uptime) : una}</span>
      <span class="item">
        Net ↓ {st.rx !== null ? rateText(st.rx) : '…'} ↑ {st.tx !== null ? rateText(st.tx) : '…'}
      </span>
    {/if}
  </span>
  {#if pane && hardware}
    <span class="chip small" title={hardware.collectedAt ? `From the Redfish cache, ${relativeTime(hardware.collectedAt, now)}` : 'From the Redfish cache'}>
      <span class="lr-visually-hidden">Hardware:</span>
      <Badge status={powerStatus[hardware.power]} label={powerWords[hardware.power]} />
      <Badge status={healthStatus[hardware.health]} label={healthWords[hardware.health]} />
      {#if hardware.hottest !== null}<span class="mono-small">{Math.round(hardware.hottest)} °C</span>{/if}
      {#if hardware.collectedAt}<span class="muted">{relativeTime(hardware.collectedAt, now)}</span>{/if}
    </span>
  {/if}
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

<style>
  .bar {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    padding: 0 var(--space-2);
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

  /* Items wrap to a second line in a narrow pane rather than being cut. */
  .values {
    display: flex;
    flex: 1 1 auto;
    flex-wrap: wrap;
    align-items: center;
    column-gap: var(--space-3);
    min-width: 0;
  }

  .item {
    white-space: nowrap;
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
  }

  meter {
    width: 3rem;
    height: var(--space-2);
  }

  .chip {
    white-space: nowrap;
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    padding-left: var(--space-2);
    border-left: 1px solid var(--border-100);
  }

  .muted {
    color: var(--ink-200);
  }

  /* Sentences read in the UI font; only numbers are monospaced. */
  .msg {
    font-family: var(--font-sans);
  }

  .actions {
    display: inline-flex;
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
</style>
