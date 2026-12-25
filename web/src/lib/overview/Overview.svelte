<!--
  All hosts of a workspace at a glance (R0.17): what is wrong, what could not
  be checked, and since when an answer is old. One call reads it, again each
  minute while the page is on screen. The server decides what is shown.
-->
<script lang="ts">
  import { replaceState } from '$app/navigation';
  import { onDestroy } from 'svelte';
  import { errorText, getApi } from '../api';
  import { chooseTargets, retryHost } from '../alerts/api';
  import { kindName, pauseText, reasonWords, retryable } from '../alerts/words';
  import { refusal, utc } from '../audit/api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import NoWorkspace from '../components/NoWorkspace.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import SortHeader from '../components/SortHeader.svelte';
  import { pages } from '../pages';
  import { nextSort, type Sort } from '../sort';
  import TotpNotice from '../totp/Notice.svelte';
  import type { Status } from '../types';
  import { listWorkspaces, type Workspace } from '../workspace/api';
  import { getOverview, type Overview, type OverviewHost } from './api';
  import ChecksDialog from './ChecksDialog.svelte';
  import { age, hardwareText, shown, stateNames, stateOf, states, stateText, type Filter, type SortKey, type State } from './state';

  const api = getApi();
  /** Rows drawn at once; more on request. */
  const step = 200;
  const reloadMs = 60_000;
  const badges: Record<State, Status> = { problem: 'crit', failed: 'warn', unsure: 'unknown', ok: 'ok', unchecked: 'unknown' };
  const columns: [SortKey, string][] = [
    ['name', 'Host'],
    ['environment', 'Environment'],
    ['state', 'State'],
    ['problems', 'Open problems'],
    ['checked', 'Last check'],
    ['hardware', 'Hardware'],
  ];

  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let startError = $state('');
  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let data = $state.raw<Overview | null>(null);
  let loading = $state(false);
  let error = $state('');
  let filter = $state<Filter>({ state: '', text: '', environment: '' });
  let sort = $state<Sort<SortKey>>({ key: 'state', asc: true });
  let limit = $state(step);
  let open = $state<Record<string, boolean>>({});
  let chosen = $state<Record<string, boolean>>({});
  let asking = $state<{ add: boolean; hosts: { id: string; name: string }[] } | null>(null);
  let retrying = $state('');
  let notice = $state('');
  let gen = 0;

  const admin = $derived(!!current && current.role === 'admin' && !current.limited);
  const rows = $derived(data ? shown(data.hosts, filter, sort) : []);
  const drawn = $derived(rows.slice(0, limit));
  const counts = $derived.by(() => {
    const out = Object.fromEntries(states.map((s) => [s, 0])) as Record<State, number>;
    for (const h of data?.hosts ?? []) out[stateOf(h)]++;
    return out;
  });
  const picked = $derived((data?.hosts ?? []).filter((h) => chosen[h.id]));
  const allDrawn = $derived(drawn.length > 0 && drawn.every((h) => chosen[h.id]));
  const link = (href: string) => `${href}?${new URLSearchParams({ w: current?.id ?? '' })}`;
  const hostLink = (id: string) => `/?${new URLSearchParams({ w: current?.id ?? '', host: id })}`;

  // A new filter or order starts at the top again.
  $effect(() => {
    void [filter.state, filter.text, filter.environment, sort.key, sort.asc];
    limit = step;
  });

  async function start() {
    phase = 'loading';
    const res = await listWorkspaces(api);
    if (!res.ok) {
      startError = errorText(res);
      phase = 'failed';
      return;
    }
    workspaces = res.data;
    phase = 'ready';
    const wanted = new URL(location.href).searchParams.get('w');
    const ws = workspaces.find((w) => w.id === wanted) ?? workspaces[0];
    if (ws) openWorkspace(ws);
  }

  function openWorkspace(ws: Workspace) {
    current = ws;
    data = null;
    [error, notice] = ['', ''];
    [open, chosen, asking] = [{}, {}, null];
    limit = step;
    const url = new URL(location.href);
    url.searchParams.set('w', ws.id);
    try {
      if (url.href !== location.href) replaceState(url, {});
    } catch {
      // Before the router starts.
    }
    void load();
  }

  async function load() {
    if (!current) return;
    const at = ++gen;
    loading = true;
    const res = await getOverview(api, current.id);
    if (at !== gen) return;
    loading = false;
    if (!res.ok) {
      error = refusal(res, 'the overview');
      return;
    }
    error = '';
    data = res.data;
    const known = new Set(res.data.hosts.map((h) => h.id));
    chosen = Object.fromEntries(Object.entries(chosen).filter(([id, on]) => on && known.has(id)));
  }

  const timer = setInterval(() => {
    if (!document.hidden && !loading && !asking) void load();
  }, reloadMs);
  onDestroy(() => clearInterval(timer));

  function pick(event: Event) {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) openWorkspace(ws);
  }

  function toggleAll(on: boolean) {
    const next = { ...chosen };
    for (const h of drawn) next[h.id] = on;
    chosen = next;
  }

  function ask(add: boolean) {
    notice = '';
    asking = { add, hosts: picked.map((h) => ({ id: h.id, name: h.name })) };
  }

  function done() {
    notice = asking?.add ? 'The hosts are checked from now on.' : 'The hosts are not checked any more.';
    asking = null;
    chosen = {};
    void load();
  }

  async function retry(h: OverviewHost) {
    if (!current || retrying) return;
    retrying = h.id;
    notice = '';
    const res = await retryHost(api, current.id, h.id);
    retrying = '';
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    notice = `${h.name} is tried again in a moment.`;
    void load();
  }

  void start();
</script>

{#snippet hardware(h: OverviewHost)}
  {@const word = hardwareText[h.hardware]}
  {#if h.hardware === ''}
    <span class="muted">No BMC state</span>
  {:else if !word}
    Not known
  {:else if h.hardwareStale}
    Not known <span class="small muted">(was {word}{h.hardwareAt ? ` ${age(h.hardwareAt, data?.now ?? '')}` : ''})</span>
  {:else}
    {word}
    {#if h.hardwareAt}<span class="small muted">{age(h.hardwareAt, data?.now ?? '')}</span>{/if}
  {/if}
{/snippet}

{#snippet details(h: OverviewHost)}
  {@const now = data?.now ?? ''}
  {#if !h.chosen}
    <p class="small">
      This host is not checked. {admin ? 'Choose it and use “Check these hosts”.' : 'A workspace admin chooses which hosts are checked.'}
    </p>
  {:else}
    {#if h.reason}<p class="small">Could not be checked: {reasonWords(h.reason)}</p>{/if}
    {#if h.stale}
      <p class="small">
        {h.seen ? `What is listed here is from the last check that worked, ${age(h.seen, now)}. It says nothing about now.` : 'No check has worked yet.'}
      </p>
    {/if}
    {#if h.problems.length}
      <h3 class="label">Open problems</h3>
      <ul>
        {#each h.problems as p (p.kind)}
          <li class="small">
            <span class="strong">{kindName(p.kind)}</span>{p.detail ? `: ${p.detail}` : ''}
            {#if p.since}<span class="muted">since <time datetime={p.since} title={utc(p.since)}>{age(p.since, now)}</time></span>{/if}
          </li>
        {/each}
      </ul>
    {/if}
    {#if h.findings.length}
      <h3 class="label">Last answers</h3>
      <ul>
        {#each h.findings as f (f.kind)}
          <li class="small">
            <span class="strong">{kindName(f.kind)}</span>:
            {#if f.state === 'unknown'}not known{f.detail ? `: ${f.detail}` : ''}
            {:else if f.state === 'bad'}wrong{f.detail ? `: ${f.detail}` : ''}
            {:else}{h.stale ? 'was fine' : 'fine'}{/if}
          </li>
        {/each}
      </ul>
    {/if}
  {/if}
{/snippet}

<main class="overview lr-page">
  <PageHeader title={pages.overview.label} icon={pages.overview.icon} description="Every host at a glance: what is wrong and what is not known.">
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="overview-workspace">Workspace</label>
        <select id="overview-workspace" class="lr-input" value={current?.id} onchange={pick}>
          {#each workspaces as w (w.id)}<option value={w.id}>{w.name} ({w.role})</option>{/each}
        </select>
      </div>
    {/if}
    {#snippet action()}
      {#if current}<Button disabled={loading} onclick={load}>Refresh</Button>{/if}
    {/snippet}
  </PageHeader>

  <TotpNotice workspace={current?.id} />

  {#if phase === 'loading'}
    <p class="small muted" role="status">Loading workspaces…</p>
  {:else if phase === 'failed'}
    <p class="lr-field__error" role="alert">{startError}</p>
    <Button onclick={start}>Try again</Button>
  {:else if workspaces.length === 0}
    <EmptyState icon={pages.overview.icon} text="No workspace yet"><NoWorkspace ask /></EmptyState>
  {:else}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    {#if notice}<p class="small" role="status">{notice}</p>{/if}
    {#if !data}
      {#if loading}<p class="small muted" role="status">Loading the hosts…</p>{/if}
    {:else}
      {#if !data.enabled}
        <p class="banner small">
          Alerts are off, so no host is checked. {#if admin}<a href={link(pages.alerts.href)}>Turn them on under Alerts</a>.{:else}A workspace admin can turn
            them on.{/if}
        </p>
      {:else if data.pausedReason}
        <p class="banner small" role="status">
          {pauseText(data.pausedReason)}
          {#if data.pausedSince}Since <time datetime={data.pausedSince}>{utc(data.pausedSince)}</time>.{/if}
          {#if admin && data.pausedReason === 'owner'}<a href={link(pages.alerts.href)}>Take over under Alerts</a>.{/if}
        </p>
      {:else if admin}
        <p class="small"><a href={link(pages.alerts.href)}>Alerts and channels</a></p>
      {/if}

      <div class="tiles" role="group" aria-label="Filter by state">
        {#each states as s (s)}
          <button type="button" class="lr-btn lr-btn--secondary tile" aria-pressed={filter.state === s} onclick={() => (filter.state = filter.state === s ? '' : s)}>
            <span class="heading-2">{counts[s]}</span>
            <span class="small">{stateNames[s]}</span>
          </button>
        {/each}
      </div>

      <div class="lr-formrow">
        <div class="lr-field">
          <label class="lr-field__label" for="overview-text">Find by name</label>
          <input id="overview-text" class="lr-input" type="search" autocomplete="off" spellcheck="false" bind:value={filter.text} />
        </div>
        <div class="lr-field">
          <label class="lr-field__label" for="overview-env">Environment</label>
          <select id="overview-env" class="lr-input" bind:value={filter.environment}>
            <option value="">All</option>
            <option value="prod">prod</option>
            <option value="staging">staging</option>
            <option value="lab">lab</option>
            <option value="none">Not set</option>
          </select>
        </div>
      </div>

      {#if admin && picked.length > 0}
        <div class="actions" role="group" aria-label="Chosen hosts">
          <span class="small">{picked.length} chosen</span>
          <Button variant="primary" disabled={picked.length > 1000} onclick={() => ask(true)}>Check these hosts</Button>
          <Button onclick={() => ask(false)} disabled={picked.length > 1000}>Stop checking</Button>
          <Button variant="ghost" onclick={() => (chosen = {})}>Clear the choice</Button>
          {#if picked.length > 1000}<span class="lr-field__error">Choose at most 1,000 hosts at once.</span>{/if}
        </div>
      {/if}

      {#if data.more}<p class="small" role="status">This workspace has more hosts than this page takes. Only the first are listed.</p>{/if}

      {#if data.hosts.length === 0}
        <EmptyState icon={pages.overview.icon} text="No host here yet.">Add hosts on the Hosts page.</EmptyState>
      {:else if rows.length === 0}
        <p class="small muted" role="status">No host matches.</p>
      {:else}
        <div class="scroll">
          <table class="lr-hosttable" aria-label="Hosts">
            <thead>
              <tr>
                {#if admin}
                  <th scope="col">
                    <input type="checkbox" aria-label="Choose all shown hosts" checked={allDrawn} onchange={(e) => toggleAll(e.currentTarget.checked)} />
                  </th>
                {/if}
                {#each columns as [key, label] (key)}
                  <SortHeader {label} asc={sort.key === key ? sort.asc : undefined} onSort={() => (sort = nextSort(sort, key))} />
                {/each}
                <th scope="col"><span class="lr-visually-hidden">Details</span></th>
              </tr>
            </thead>
            <tbody>
              {#each drawn as h (h.id)}
                {@const state = stateOf(h)}
                <tr>
                  {#if admin}
                    <td><input type="checkbox" aria-label="Choose {h.name}" checked={!!chosen[h.id]} onchange={(e) => (chosen[h.id] = e.currentTarget.checked)} /></td>
                  {/if}
                  <td><a class="mono-small" href={hostLink(h.id)}>{h.name}</a></td>
                  <td><EnvironmentTag environment={h.environment} /></td>
                  <td>
                    <Badge status={badges[state]} label={stateText(h, data.now)} />
                    {#if h.chosen && h.reason}<div class="small muted">{reasonWords(h.reason)}</div>{/if}
                    {#if admin && h.chosen && retryable(h.reason)}
                      <Button disabled={retrying === h.id} onclick={() => retry(h)}>Try again <span class="lr-visually-hidden">on {h.name}</span></Button>
                    {/if}
                  </td>
                  <td>
                    {#if h.problems.length}
                      {h.problems.map((p) => kindName(p.kind)).join(', ')}
                    {:else}
                      <span class="muted">{state === 'ok' ? 'None' : 'Not known'}</span>
                    {/if}
                  </td>
                  <td class="small">
                    {#if !h.chosen}
                      <span class="muted">Never</span>
                    {:else if !h.checked}
                      Not yet
                    {:else}
                      <time datetime={h.checked} title={utc(h.checked)}>{age(h.checked, data.now)}</time>
                      {#if h.seen !== h.checked}
                        <div class="muted">{h.seen ? `last worked ${age(h.seen, data.now)}` : 'never worked'}</div>
                      {/if}
                    {/if}
                  </td>
                  <td>{@render hardware(h)}</td>
                  <td>
                    <Button variant="ghost" aria-expanded={!!open[h.id]} onclick={() => (open[h.id] = !open[h.id])}>
                      {open[h.id] ? 'Hide' : 'Details'} <span class="lr-visually-hidden">of {h.name}</span>
                    </Button>
                  </td>
                </tr>
                {#if open[h.id]}
                  <tr class="more">
                    <td colspan={admin ? 8 : 7}>{@render details(h)}</td>
                  </tr>
                {/if}
              {/each}
            </tbody>
          </table>
        </div>
        {#if rows.length > drawn.length}
          <p class="small">
            {drawn.length} of {rows.length} hosts are listed.
            <Button onclick={() => (limit += step)}>Show more</Button>
          </p>
        {/if}
      {/if}
    {/if}
  {/if}
</main>

{#if asking && current}
  <ChecksDialog workspace={current.id} hosts={asking.hosts} add={asking.add} onDone={done} onClose={() => (asking = null)} />
{/if}

<style>
  .overview {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  .overview p,
  h3 {
    margin: 0;
  }

  .banner {
    padding: var(--space-3);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
    background: var(--bg-100);
  }

  .tiles,
  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
  }

  .tile {
    flex-direction: column;
    align-items: flex-start;
    height: auto;
    padding: var(--space-2) var(--space-4);
  }

  .tile[aria-pressed='true'] {
    background: var(--accent-subtle);
    border-color: var(--accent-text);
  }

  .scroll {
    flex: none;
    overflow-x: auto;
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
    vertical-align: top;
  }

  .more td {
    background: var(--bg-100);
    overflow-wrap: anywhere;
  }

  ul {
    margin: var(--space-1) 0 var(--space-2);
    padding-left: var(--space-4);
  }

  .strong {
    font-weight: 600;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
