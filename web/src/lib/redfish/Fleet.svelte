<!--
  The fleet status table (T5.2 Decision 3): the hosts of a folder's whole
  subtree, a smart folder or Unfiled, with the Redfish status the shared
  store holds. The host list is read once when the view opens; the status
  follows the store. Sorting and filtering happen here, never on a BMC.
  Host names and every status value are rendered as text.
-->
<script lang="ts">
  import ArrowDown from '@lucide/svelte/icons/arrow-down';
  import ArrowLeft from '@lucide/svelte/icons/arrow-left';
  import ArrowUp from '@lucide/svelte/icons/arrow-up';
  import { onMount } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import HostRow from '../components/HostRow.svelte';
  import Input from '../components/Input.svelte';
  import type { HostSummary } from '../types';
  import { fleetLimit, type Host } from '../workspace/api';
  import BulkBar from '../workspace/BulkBar.svelte';
  import type { Chosen } from '../workspace/chosen.svelte';
  import { defaultSort, filterFleet, firstDir, loadFleet, sortFleet, sourceName, type FleetSource, type Sort, type SortKey } from './fleet';
  import type { RedfishStatus } from './status.svelte';

  interface Props {
    workspace: string;
    source: FleetSource;
    status: RedfishStatus | null;
    /** The host the detail panel shows, marked in the table. */
    currentHost?: string | null;
    onSelect: (host: Host) => void;
    onBack: () => void;
    /** The hosts chosen for editing together; absent for a role that cannot edit. */
    chosen?: Chosen;
    onEditChosen?: () => void;
  }

  let { workspace, source, status, currentHost = null, onSelect, onBack, chosen, onEditChosen }: Props = $props();

  const api = getApi();

  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let error = $state('');
  let hosts = $state.raw<Host[]>([]);
  let capped = $state(false);
  let sort = $state<Sort>(defaultSort);
  let text = $state('');
  let problemsOnly = $state(false);
  let gen = 0;

  async function load() {
    const g = ++gen;
    phase = 'loading';
    const res = await loadFleet(api, workspace, source);
    if (g !== gen) return;
    if (!res.ok) {
      error = errorText(res);
      phase = 'failed';
      return;
    }
    hosts = res.data.hosts;
    capped = res.data.capped;
    phase = 'ready';
  }

  let heading = $state<HTMLHeadingElement>();

  onMount(() => {
    // Focus leaves the hidden tabs, so no keystroke reaches a terminal unseen.
    heading?.focus();
    void load();
    return () => void gen++;
  });

  const byId = $derived(new Map(hosts.map((h) => [h.id, h])));
  const rows = $derived<HostSummary[]>(
    hosts.map((h) => ({ id: h.id, name: h.name, environment: h.environment, icon: h.icon, detectedIcon: h.detectedIcon, bmc: status?.summaryOf(h.id) ?? null })),
  );
  const shown = $derived(sortFleet(filterFleet(rows, text, problemsOnly), sort));
  const now = $derived(status?.loadedAt ?? new Date());

  const columns: { key: SortKey; label: string }[] = [
    { key: 'name', label: 'Host' },
    { key: 'power', label: 'Power' },
    { key: 'health', label: 'Health' },
    { key: 'alerts', label: 'Alerts' },
    { key: 'status', label: 'Status' },
    { key: 'lastPoll', label: 'Last poll' },
  ];

  function sortBy(key: SortKey) {
    if (sort.key === key) sort = { key, dir: sort.dir === 'ascending' ? 'descending' : 'ascending' };
    else sort = { key, dir: firstDir[key] };
  }

  const allShown = $derived(!!chosen && shown.length > 0 && shown.every((r) => chosen.has(r.id)));

  function check(r: HostSummary, range: boolean) {
    if (range) chosen!.range(shown.map((x) => x.id), r.id);
    else chosen!.toggle(r.id);
  }

  function select(r: HostSummary) {
    const h = byId.get(r.id);
    if (h) onSelect(h);
  }
</script>

<section class="fleet" aria-labelledby="fleet-title">
  <header class="fleet-head">
    <Button variant="ghost" onclick={onBack}>{#snippet icon()}<ArrowLeft />{/snippet}Back to tabs</Button>
    <h1 id="fleet-title" class="heading-2" tabindex="-1" bind:this={heading}>Hardware status: {sourceName(source)}</h1>
  </header>

  {#if phase === 'loading'}
    <p class="note" role="status">Loading hosts…</p>
  {:else if phase === 'failed'}
    <p class="lr-field__error" role="alert">{error}</p>
    <Button onclick={load}>Try again</Button>
  {:else}
    <div class="controls">
      <Input label="Filter by name" type="search" autocomplete="off" bind:value={text} />
      <label class="check"><input type="checkbox" bind:checked={problemsOnly} />Problems only</label>
    </div>
    <p class="note" role="status">
      {shown.length === hosts.length ? `${hosts.length} hosts` : `${shown.length} of ${hosts.length} hosts`}{status?.error
        ? '. Status could not refresh; showing the last read.'
        : ''}
    </p>
    {#if capped}
      <p class="note">Showing the first {fleetLimit.toLocaleString('en-US')} hosts. Narrow it with a smart folder.</p>
    {/if}
    {#if chosen && onEditChosen}<BulkBar {chosen} onEdit={onEditChosen} />{/if}
    <table class="lr-hosttable">
      <thead>
        <tr>
          {#if chosen}
            <th scope="col">
              <input
                type="checkbox"
                aria-label="Choose all shown hosts"
                checked={allShown}
                onchange={(e) => {
                  const ids = shown.map((r) => r.id);
                  if (e.currentTarget.checked) chosen.add(...ids);
                  else chosen.delete(...ids);
                }}
              />
            </th>
          {/if}
          {#each columns as c (c.key)}
            <th scope="col" aria-sort={sort.key === c.key ? sort.dir : undefined}>
              <button type="button" class="lr-hosttable__sort" onclick={() => sortBy(c.key)}>
                {c.label}
                {#if sort.key === c.key}
                  <span aria-hidden="true">{#if sort.dir === 'ascending'}<ArrowUp size={12} />{:else}<ArrowDown size={12} />{/if}</span>
                {/if}
              </button>
            </th>
          {/each}
        </tr>
      </thead>
      <tbody>
        {#each shown as r (r.id)}
          <HostRow host={r} current={r.id === currentHost} onSelect={select} checked={chosen?.has(r.id)} onCheck={chosen ? check : undefined} {now} />
        {/each}
      </tbody>
    </table>
    {#if shown.length === 0}
      <p class="note">{hosts.length === 0 ? 'No hosts here.' : 'No host matches the filter.'}</p>
    {/if}
  {/if}
</section>

<style>
  .fleet {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding: var(--space-4);
    min-width: 0;
  }

  .fleet-head {
    display: flex;
    align-items: center;
    gap: var(--space-3);
  }

  .fleet-head h1 {
    margin: 0;
    overflow-wrap: anywhere;
  }

  .controls {
    display: flex;
    align-items: flex-end;
    gap: var(--space-4);
  }

  .check {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    min-height: var(--space-8);
  }

  .note {
    margin: 0;
    color: var(--ink-200);
  }
</style>
