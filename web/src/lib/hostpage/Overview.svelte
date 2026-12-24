<!--
  A host at a glance (R0.16): its figures, what needs attention, its hardware
  from the Redfish cache and its busiest processes. One reading when the page
  opens and one for each Refresh. What is not known is said to be unknown.
-->
<script lang="ts">
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import { onMount } from 'svelte';
  import type { ApiResult } from '../api';
  import Button from '../components/Button.svelte';
  import SortHeader from '../components/SortHeader.svelte';
  import { nextSort, sorted, type Sort } from '../sort';
  import { failureText, listUpdates, readCrontab, readVitals, type Crontab, type Updates, type Vitals } from '../servertools/api';
  import type { ToolsContext } from '../servertools/context';
  import { bytes, serverTime } from '../servertools/format';
  import { relativeTime } from '../time';
  import { diskNearlyFull, findings, unchecked, type Finding } from './attention';
  import Hardware from './Hardware.svelte';
  import type { HostPage } from './host-pages.svelte';

  let { ctx, page, visible }: { ctx: ToolsContext; page: HostPage; visible: boolean } = $props();

  let vitals = $state.raw<Vitals | null>(null);
  let updates = $state.raw<Updates | null>(null);
  let crontab = $state.raw<Crontab | null>(null);
  let errors = $state<{ vitals: string; updates: string; cron: string }>({ vitals: '', updates: '', cron: '' });
  let loading = $state(false);
  let at = $state<Date | null>(null);
  let reading = 0;

  async function refresh() {
    const mine = ++reading;
    loading = true;
    const take = async <T,>(what: keyof typeof errors, ask: Promise<ApiResult<T>>, put: (v: T | null) => void) => {
      const res = await ask;
      if (mine !== reading) return;
      errors[what] = failureText(res);
      put(res.ok ? res.data : null);
    };
    await Promise.all([
      take('vitals', readVitals(ctx.api, ctx.target), (v) => (vitals = v)),
      take('updates', listUpdates(ctx.api, ctx.target), (v) => (updates = v)),
      ctx.overview.cron.available ? take('cron', readCrontab(ctx.api, ctx.target), (v) => (crontab = v)) : Promise.resolve(),
    ]);
    if (mine !== reading) return;
    loading = false;
    at = new Date();
    const failedJobs = (crontab?.lines ?? []).filter((l) => l.kind === 'job' && l.last?.state === 'failed').length;
    page.notes = {
      services: vitals?.failed.length ? `${vitals.failed.length} failed` : '',
      updates: updates?.packages.length ? String(updates.packages.length) : '',
      cron: failedJobs ? `${failedJobs} failed` : '',
    };
  }

  onMount(() => {
    void refresh();
    return () => void reading++;
  });

  const found = $derived(findings(vitals, updates, crontab));
  const notChecked = $derived(loading && !vitals ? [] : unchecked(ctx.overview, vitals, updates, crontab));

  function go(f: Finding) {
    if (f.section === 'services') page.failed++;
    page.section = f.section;
  }

  /** The host's order of processes until CPU or Memory is chosen, the largest first. */
  let sort = $state<Sort<'cpu' | 'memory'> | null>(null);
  const sortOf = (key: 'cpu' | 'memory') => (sort?.key === key ? sort.asc : undefined);
  const processes = $derived.by(() => {
    const all = vitals?.processes ?? [];
    const by = sort?.key;
    return sort && by ? sorted(all, (a, b) => a[by] - b[by], sort.asc) : all;
  });

  const root = $derived(vitals?.disks.find((d) => d.mount === '/') ?? vitals?.disks[0]);
  /** Other file systems that are nearly full, or all of them on request. */
  const others = $derived((vitals?.disks ?? []).filter((d) => d !== root));

  function duration(seconds: number): string {
    if (seconds < 0) return 'Unknown';
    const h = Math.floor(seconds / 3600);
    if (h >= 48) return `${Math.floor(h / 24)} days`;
    return h >= 1 ? `${h} h` : `${Math.floor(seconds / 60)} min`;
  }
  const share = (n: number) => (n < 0 ? 'Unknown' : `${new Intl.NumberFormat(undefined, { maximumFractionDigits: n < 10 ? 1 : 0 }).format(n)}%`);
  const memory = $derived(vitals && vitals.memTotal > 0 ? Math.round((vitals.memUsed / vitals.memTotal) * 100) : -1);
</script>

<div class="st-bar">
  <h2 class="heading-2 grow">Overview</h2>
  {#if at}<span class="small st-muted">Read {at.toLocaleTimeString()}</span>{/if}
  <Button disabled={loading} onclick={() => void refresh()}>{#snippet icon()}<RefreshCw />{/snippet}Refresh</Button>
</div>

{#if errors.vitals}<p class="lr-field__error" role="alert">{errors.vitals}</p>{/if}

{#snippet tile(name: string, value: string, percent: number, warn: boolean, detail: string)}
  <div class="panel tile">
    <h3 class="body st-muted">{name}</h3>
    <p class="heading-1">{value}</p>
    {#if percent >= 0}
      <meter class="bar" class:warn min="0" max="100" value={percent} aria-label="{name}: {value}"></meter>
    {/if}
    <p class="small st-muted">{detail}</p>
  </div>
{/snippet}

<div class="tiles" aria-busy={loading}>
  {#if vitals}
    {@const v = vitals}
    {@render tile('CPU', share(v.cpu), v.cpu, v.cpu >= 90, `${v.cores < 0 ? 'Unknown number of' : v.cores} cores, load ${v.load || 'unknown'}`)}
    {@render tile('Memory', share(memory), memory, memory >= 90, memory < 0 ? 'Not known' : `${bytes(v.memUsed)} of ${bytes(v.memTotal)} used`)}
    {#if root}
      {@render tile(`Disk ${root.mount}`, `${root.percent}%`, root.percent, diskNearlyFull(root), `${bytes(root.used)} of ${bytes(root.total)} used`)}
    {:else}
      {@render tile('Disk', 'Unknown', -1, false, 'Not known')}
    {/if}
    {@render tile('Running for', duration(v.uptimeSeconds), -1, false, v.since ? `Since ${serverTime(v.since)}, ${ctx.overview.zone}` : 'Not known')}
  {:else if !errors.vitals}
    <p class="small st-muted" role="status">Reading the host…</p>
  {/if}
</div>

{#if others.length}
  <details class="small">
    <summary>{others.length} more file system{others.length === 1 ? '' : 's'}</summary>
    <ul class="plain">
      {#each others as d (d.mount)}
        <li><span class="mono-small">{d.mount}</span> {d.percent}% of {bytes(d.total)}{diskNearlyFull(d) ? ', nearly full' : ''}</li>
      {/each}
    </ul>
  </details>
{/if}

<div class="two">
  <section class="panel" aria-labelledby="attention-{page.id}">
    <h3 id="attention-{page.id}" class="label">Needs attention</h3>
    {#if found.length}
      <ul class="plain findings">
        {#each found as f (f.text)}
          <li>
            <span class="st-dot st-dot--{f.level}" aria-hidden="true"></span>
            <span class="grow"><span class="lr-visually-hidden">{f.level === 'crit' ? 'Problem:' : 'Warning:'}</span> {f.text}</span>
            <Button aria-label="{f.label}: {f.text}" onclick={() => go(f)}>{f.label}</Button>
          </li>
        {/each}
      </ul>
    {:else if loading}
      <p class="small st-muted" role="status">Checking…</p>
    {:else if vitals || updates || crontab}
      <p class="small">Nothing found in what was checked.</p>
    {/if}
    {#if notChecked.length}
      <p class="small st-muted">Not checked:</p>
      <ul class="small st-muted">
        {#each notChecked as n (n)}<li>{n}</li>{/each}
      </ul>
    {/if}
  </section>
  <section class="panel" aria-labelledby="hardware-{page.id}">
    <h3 id="hardware-{page.id}" class="label">Hardware</h3>
    <Hardware {page} {visible} />
  </section>
</div>

{#if vitals}
  <section class="stack" aria-labelledby="processes-{page.id}">
    <h3 id="processes-{page.id}" class="label">Top processes</h3>
    {#if vitals.processes.length}
      <div class="st-cq">
        <table class="lr-hosttable st-table">
          <thead><tr><th scope="col">Process</th><th scope="col">User</th>
            <SortHeader label="CPU" asc={sortOf('cpu')} onSort={() => (sort = nextSort(sort, 'cpu', false))} />
            <SortHeader label="Memory" asc={sortOf('memory')} onSort={() => (sort = nextSort(sort, 'memory', false))} />
          </tr></thead>
          <tbody>
            {#each processes as p (p.pid)}
              <tr>
                <th scope="row" class="mono-small">{p.name}</th>
                <td data-label="User" class="mono-small">{p.user || 'unknown'}</td>
                <td data-label="CPU">{share(p.cpu)}</td>
                <td data-label="Memory">{share(p.memory)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      <p class="small st-muted">Shares of the whole host, measured over one second{at ? `, ${relativeTime(at)}` : ''}.</p>
    {:else}
      <p class="small st-muted">The host did not say.</p>
    {/if}
  </section>
{/if}

<style>
  .grow {
    flex: 1;
    min-width: 0;
  }

  .heading-2,
  .label,
  .tile :is(h3, p) {
    margin: 0;
  }

  .panel {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    min-width: 0;
    padding: var(--space-4);
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-lg);
  }

  .stack {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .tiles {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr));
    gap: var(--space-4);
  }

  .tile {
    gap: var(--space-1);
  }

  .bar {
    width: 100%;
    height: var(--space-2);
    border: 0;
    border-radius: var(--radius-full);
    background: var(--bg-200);
    appearance: none;
    overflow: hidden;
  }

  .bar::-webkit-meter-bar {
    border: 0;
    border-radius: var(--radius-full);
    background: var(--bg-200);
  }

  .bar::-webkit-meter-optimum-value {
    border-radius: var(--radius-full);
    background: var(--ink-200);
  }

  .bar::-moz-meter-bar {
    background: var(--ink-200);
  }

  .bar.warn::-webkit-meter-optimum-value {
    background: var(--status-warn);
  }

  .bar.warn::-moz-meter-bar {
    background: var(--status-warn);
  }

  .two {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(22rem, 100%), 1fr));
    gap: var(--space-4);
  }

  .plain {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .findings li {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }
</style>
