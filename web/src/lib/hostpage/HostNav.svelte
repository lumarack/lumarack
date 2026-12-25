<!-- The sections of a host page (R0.16). -->
<script lang="ts">
  import type { HostPage, Section } from './host-pages.svelte';
  import { sections } from './HostPageBody.svelte';

  /** side: two hosts share these sections, so a note about one of them would mislead. */
  let { page, side = false, onGo }: { page: HostPage; side?: boolean; onGo: (s: Section) => void } = $props();
</script>

<nav class="nav" aria-label="Sections of {page.hostName}{side && page.beside ? ` and ${page.beside.hostName}` : ''}">
  {#each sections as s (s.id)}
    {@const Icon = s.icon}
    {@const note = side ? '' : (page.notes[s.id] ?? '')}
    <button type="button" aria-current={page.section === s.id ? 'page' : undefined} onclick={() => onGo(s.id)}>
      <Icon size={20} aria-hidden="true" />
      <span class="label-text">{s.label}</span>
      {#if note}<span class="small note">{note}</span>{/if}
    </button>
  {/each}
</nav>

<style>
  .nav {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding: var(--space-4) var(--space-3);
    background: var(--bg-000);
    border-right: 1px solid var(--border-100);
    overflow-y: auto;
  }

  button {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    min-height: 36px;
    padding: 0 var(--space-3);
    border: 0;
    border-radius: var(--radius-md);
    background: none;
    color: var(--ink-100);
    font: inherit;
    text-align: left;
    cursor: pointer;
    white-space: nowrap;
  }

  button > :global(svg) {
    flex: none;
    color: var(--ink-200);
  }

  button:hover {
    background: var(--bg-200);
  }

  button[aria-current] {
    background: var(--accent-subtle);
    font-weight: 600;
  }

  button[aria-current] > :global(svg) {
    color: var(--accent-text);
  }

  button:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .label-text {
    flex: 1;
  }

  .note {
    color: var(--ink-200);
  }

  /* A narrow window: the sections stand in a row that scrolls. */
  @media (max-width: 56rem) {
    .nav {
      flex-direction: row;
      padding: var(--space-2) var(--space-3);
      border-right: 0;
      border-bottom: 1px solid var(--border-100);
      overflow: auto hidden;
    }
  }
</style>
