<!-- The open host pages, as tabs above the page and as a way back to them from the workspace (R0.16). -->
<script lang="ts">
  import LockOpen from '@lucide/svelte/icons/lock-open';
  import X from '@lucide/svelte/icons/x';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import TabStrip from '../tabstrip/TabStrip.svelte';
  import type { HostPages } from './host-pages.svelte';

  let { pages, onBack }: { pages: HostPages; onBack?: () => void } = $props();

  const twice = $derived(new Set(pages.list.filter((p) => pages.list.some((q) => q !== p && q.hostName === p.hostName)).map((p) => p.id)));
  const entries = $derived(pages.list.map((p) => ({ id: p.id, label: p.hostName, detail: twice.has(p.id) ? p.endpoint : '', environments: [p.environment] })));
</script>

<nav class="hosts" aria-label="Open host pages">
  {#if onBack}<Button variant="ghost" onclick={onBack}>All hosts</Button>{/if}
  <TabStrip {entries} active={pages.current} onPick={(id) => (pages.current = id)}>
    {#each pages.list as p (p.id)}
      {@const current = p.id === pages.current}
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
  </TabStrip>
</nav>

<style>
  .hosts > :global(.lr-btn) {
    flex: none;
    white-space: nowrap;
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
