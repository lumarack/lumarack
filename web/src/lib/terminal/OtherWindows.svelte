<!--
  The pop-out windows of this browser or desktop app and the hosts each holds (T9.2b), from
  the window channel: descriptors only. Every host shows its environment.
  Show brings a window this page opened to the front.
-->
<script lang="ts">
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { DesktopWindows, MainWindows } from './moves.svelte';

  let { windows }: { windows: MainWindows | DesktopWindows } = $props();
</script>

{#if windows.others.size > 0}
  <ul class="others small" aria-label="Pop-out windows">
    {#each [...windows.others] as [w, panes], i (w)}
      <li>
        <span class="muted">Window {i + 1}:</span>
        {#each panes as p, j (j)}
          <span class="host">{p.hostName} <EnvironmentTag environment={p.environment} /></span>
        {/each}
        {#if windows.canFocus(w)}
          <button type="button" class="lr-btn lr-btn--ghost show" onclick={() => windows.focus(w)} aria-label="Show window {i + 1}">Show</button>
        {/if}
      </li>
    {/each}
  </ul>
{/if}

<style>
  .others {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2) var(--space-4);
    margin: 0;
    padding: var(--space-1) var(--space-3);
    list-style: none;
    background: var(--bg-100);
    border-bottom: 1px solid var(--border-100);
    color: var(--ink-100);
  }

  li,
  .host {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
  }

  .muted {
    color: var(--ink-200);
  }
</style>
