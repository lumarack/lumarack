<!--
  The open host pages, as tabs above the page and as a way back to them from
  the workspace (R0.16), with a plus that opens another host and, on a page,
  the choice of two hosts side by side (R0.18).
-->
<script lang="ts">
  import Columns2 from '@lucide/svelte/icons/columns-2';
  import LockOpen from '@lucide/svelte/icons/lock-open';
  import Plus from '@lucide/svelte/icons/plus';
  import X from '@lucide/svelte/icons/x';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import TabStrip from '../tabstrip/TabStrip.svelte';
  import type { HostPages } from './host-pages.svelte';

  interface Props {
    pages: HostPages;
    onBack?: () => void;
    /** Chooses a host to open. */
    onAdd: () => void;
    /** Chooses a host to show beside this one; absent off a page. */
    onBeside?: () => void;
  }

  let { pages, onBack, onAdd, onBeside }: Props = $props();
  const paired = $derived(!!pages.page?.beside);

  const twice = $derived(new Set(pages.list.filter((p) => pages.list.some((q) => q !== p && q.hostName === p.hostName)).map((p) => p.id)));
  const entries = $derived(pages.list.map((p) => ({ id: p.id, label: p.hostName, detail: twice.has(p.id) ? p.endpoint : '', environments: [p.environment] })));
</script>

<nav class="hosts" aria-label="Open host pages">
  {#if onBack}<Button variant="ghost" onclick={onBack}>All hosts</Button>{/if}
  <TabStrip {entries} active={pages.current} onPick={(id) => (pages.current = id)}>
    {#each pages.list as p (p.id)}
      {@const current = pages.shown.includes(p)}
      <li class="lr-tab lr-tab--{p.environment ?? 'none'}" class:current>
        <button type="button" class="pick" aria-current={current ? 'page' : undefined} title="Host page of {p.hostName}{twice.has(p.id) ? ` (${p.endpoint})` : ''}" onclick={() => (pages.current = p.id)}>
          <span class="name">{p.hostName}</span>
          {#if twice.has(p.id)}<span class="mono-small name">{p.endpoint}</span>{/if}
          <EnvironmentTag environment={p.environment} letter />
          {#if p.tools.sudoUntil > 0}
            <LockOpen size={16} aria-hidden="true" /><span class="lr-visually-hidden">Sudo is on</span>
          {/if}
        </button>
        <button type="button" class="close" aria-label="Close host page of {p.hostName}" title="Close" onclick={() => pages.close(p.id)}><X size={16} aria-hidden="true" /></button>
      </li>
    {/each}
    {#snippet after()}
      <Button variant="ghost" aria-label="Open another host" title="Open another host" onclick={onAdd}>{#snippet icon()}<Plus />{/snippet}</Button>
    {/snippet}
  </TabStrip>
  {#if onBeside}
    {#if paired}
      {#if pages.narrow}<span class="small muted">Too narrow for two hosts</span>{/if}
      <Button variant="ghost" title="Both hosts stay open" onclick={() => pages.alone()}>Show one host</Button>
    {:else if !pages.narrow}
      <Button variant="ghost" title="Show two hosts next to each other" onclick={onBeside}>{#snippet icon()}<Columns2 />{/snippet}Side by side…</Button>
    {/if}
  {/if}
</nav>

<style>
  .hosts > :global(.lr-btn) {
    flex: none;
    white-space: nowrap;
  }

  .muted {
    flex: none;
    color: var(--ink-200);
  }

  .hosts {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    min-width: 0;
    padding: var(--space-2) var(--space-4) 0;
    background: var(--bg-000);
    border-bottom: 1px solid var(--border-100);
  }

  .lr-tab {
    gap: var(--space-1);
    padding: 0 var(--space-1) 0 0;
    background: var(--bg-000);
  }

  .lr-tab.current {
    background: var(--bg-100);
    border-bottom: 2px solid var(--accent);
  }

  .pick,
  .close {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    border: none;
    background: none;
    color: inherit;
    font: inherit;
    cursor: pointer;
    border-radius: var(--radius-md);
  }

  .pick {
    padding: var(--space-2) var(--space-1) var(--space-2) var(--space-3);
  }

  .close {
    padding: var(--space-1);
    color: var(--ink-200);
  }

  .close:hover {
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .pick:focus-visible,
  .close:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }
</style>
