<!--
  The macro button bar above the terminal area (T9.5b): the user's pinned
  macros and the Macros panel. A button never runs a macro: a one-line
  snippet is typed into the focused pane without Enter, anything else
  opens the send dialog (Decision 7). Names are text.
-->
<script lang="ts">
  import Braces from '@lucide/svelte/icons/braces';
  import Button from '../components/Button.svelte';
  import type { Macro } from './macro';
  import type { MacroStore } from './store.svelte';

  interface Props {
    store: MacroStore;
    onUse: (m: Macro) => void;
    onPanel: () => void;
  }

  let { store, onUse, onPanel }: Props = $props();
</script>

<div class="macrobar" role="toolbar" aria-label="Macros">
  <Button variant="ghost" onclick={onPanel}>{#snippet icon()}<Braces />{/snippet}Macros</Button>
  {#each store.pinned as m (m.id)}
    {@const key = store.shortcutOf(m)}
    <Button title={key ? `${m.name} (${key})` : m.name} onclick={() => onUse(m)}>
      <span class="name">{m.name}</span>
    </Button>
  {/each}
</div>

<style>
  .macrobar {
    display: flex;
    flex-wrap: nowrap;
    gap: var(--space-1);
    align-items: center;
    padding: var(--space-1) var(--space-2);
    overflow-x: auto;
    background: var(--bg-000);
    border-bottom: 1px solid var(--border-100);
  }

  .name {
    display: inline-block;
    max-width: 12rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    vertical-align: bottom;
  }
</style>
