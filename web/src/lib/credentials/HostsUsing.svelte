<!-- The hosts that log in with, and the folders that name, a stored login, before it is changed for all of them. -->
<script lang="ts">
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { Usage } from './api';

  let { usage }: { usage: Usage } = $props();
  const n = $derived(usage.loginTotal);
</script>

{#if usage.folderTotal > 0}
  <p class="lr-field__help">
    Login of {usage.folderTotal === 1 ? 'the folder' : `${usage.folderTotal} folders:`}
    {usage.folders.map((f) => f.name).join(', ')}{usage.folderTotal > usage.folders.length ? ' and others' : ''}.
  </p>
{/if}
{#if n === 0}
  <p class="lr-field__help">No host logs in with it now.</p>
{:else}
  <details>
    <summary class="small">Used by {n} host{n === 1 ? '' : 's'}: show {n === 1 ? 'it' : 'them'}</summary>
    <ul>
      {#each usage.loginHosts as h (h.id)}
        <li class="small">{h.name} <EnvironmentTag environment={h.environment} />{h.inherited ? ', from its folder' : ''}</li>
      {/each}
    </ul>
    {#if n > usage.loginHosts.length}<p class="lr-field__help">The first {usage.loginHosts.length} of {n}.</p>{/if}
  </details>
{/if}

<style>
  p {
    margin: 0;
  }
  summary {
    cursor: pointer;
    color: var(--ink-100);
  }
  summary:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }
  ul {
    max-height: 12rem;
    overflow: auto;
    margin: var(--space-2) 0 0;
    padding-left: var(--space-6);
    color: var(--ink-100);
  }
  li {
    overflow-wrap: anywhere;
  }
</style>
