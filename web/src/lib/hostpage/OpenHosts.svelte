<!-- The open host pages, as tabs above the page and as a way back to them from the workspace (R0.16). -->
<script lang="ts">
  import LockOpen from '@lucide/svelte/icons/lock-open';
  import X from '@lucide/svelte/icons/x';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { strip } from '../strip';
  import type { HostPages } from './host-pages.svelte';

  let { pages, onBack }: { pages: HostPages; onBack?: () => void } = $props();

  const twice = $derived(new Set(pages.list.filter((p) => pages.list.some((q) => q !== p && q.hostName === p.hostName)).map((p) => p.id)));
</script>

<nav class="hosts" aria-label="Open host pages">
  {#if onBack}<Button variant="ghost" onclick={onBack}>All hosts</Button>{/if}
  <ul use:strip>
    {#each pages.list as p (p.id)}
      {@const current = p.id === pages.current}
      <li class="lr-tab lr-tab--{p.environment ?? 'none'}" class:current>
        <button type="button" class="pick" aria-current={current ? 'page' : undefined} title="Host page of {p.hostName}" onclick={() => (pages.current = p.id)}>
          <span class="name">{p.hostName}</span>
          {#if twice.has(p.id)}<span class="mono-small">{p.endpoint}</span>{/if}
          <EnvironmentTag environment={p.environment} />
          {#if p.tools.sudoUntil > 0}
            <LockOpen size={16} aria-hidden="true" /><span class="lr-visually-hidden">Sudo is on</span>
          {/if}
        </button>
        <button type="button" class="close" aria-label="Close host page of {p.hostName}" title="Close" onclick={() => pages.close(p.id)}><X size={16} aria-hidden="true" /></button>
      </li>
    {/each}
  </ul>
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

  ul {
    display: flex;
    flex: 0 1 auto;
    gap: var(--space-1);
    min-width: 0;
    margin: 0;
    padding: 0;
    list-style: none;
    overflow-x: auto;
    scrollbar-width: none; /* strip.ts */
  }

  .lr-tab {
    flex: none;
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

  .name {
    max-width: 16rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
