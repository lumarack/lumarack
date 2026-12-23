<!--
  The macro bar of the terminal area (T9.5b, R0.10): every macro of the
  workspace, pinned ones first, above or below the terminals as the user
  chose. A button never runs a macro: a one-line snippet is typed into the
  focused pane without Enter, anything else opens the send dialog
  (Decision 7). Names are text. Arrow keys, Home and End move along it, and
  the browser scrolls the focused button into view.
-->
<script lang="ts">
  import ArrowDownToLine from '@lucide/svelte/icons/arrow-down-to-line';
  import ArrowUpToLine from '@lucide/svelte/icons/arrow-up-to-line';
  import Braces from '@lucide/svelte/icons/braces';
  import CircleDot from '@lucide/svelte/icons/circle-dot';
  import Pin from '@lucide/svelte/icons/pin';
  import X from '@lucide/svelte/icons/x';
  import Button from '../components/Button.svelte';
  import type { Placement } from '../settings/store.svelte';
  import { strip } from '../strip';
  import type { Macro } from './macro';
  import type { MacroStore } from './store.svelte';

  interface Props {
    store: MacroStore;
    onUse: (m: Macro) => void;
    onPanel: () => void;
    place: Placement;
    onMove: (place: Placement) => void;
    onHide: () => void;
    /** Starts recording in the focused terminal; absent when none can record. */
    onRecord?: () => void;
  }

  let { store, onUse, onPanel, place, onMove, onHide, onRecord }: Props = $props();

  const macros = $derived([...store.pinned, ...store.macros.filter((m) => !store.isPinned(m))]);

  function onKey(e: KeyboardEvent) {
    if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
    const buttons = [...(e.currentTarget as HTMLElement).querySelectorAll<HTMLButtonElement>('button:not(:disabled)')];
    const i = buttons.indexOf(document.activeElement as HTMLButtonElement);
    if (i < 0) return;
    const to =
      e.key === 'ArrowRight' ? (i + 1) % buttons.length
      : e.key === 'ArrowLeft' ? (i - 1 + buttons.length) % buttons.length
      : e.key === 'Home' ? 0
      : e.key === 'End' ? buttons.length - 1
      : -1;
    if (to < 0) return;
    e.preventDefault();
    buttons[to].focus();
  }
</script>

<!-- svelte-ignore a11y_interactive_supports_focus -- its buttons take the focus -->
<div class="macrobar macrobar--{place}" role="toolbar" aria-label="Macros" onkeydown={onKey}>
  <Button variant="ghost" onclick={onPanel}>{#snippet icon()}<Braces />{/snippet}Macros</Button>
  <div class="list" use:strip>
    {#each macros as m (m.id)}
      {@const key = store.shortcutOf(m)}
      <Button title={key ? `${m.name} (${key})` : m.name} onclick={() => onUse(m)}>
        {#if store.isPinned(m)}<span class="pin" aria-hidden="true"><Pin size={12} /></span>{/if}
        <span class="name">{m.name}</span>
      </Button>
    {/each}
  </div>
  {#if onRecord}
    <Button variant="ghost" title="Record a macro in the focused terminal" onclick={onRecord}>
      {#snippet icon()}<CircleDot />{/snippet}Record
    </Button>
  {/if}
  <Button
    variant="ghost"
    aria-label={place === 'top' ? 'Move the macro bar to the bottom' : 'Move the macro bar to the top'}
    title={place === 'top' ? 'Move to bottom' : 'Move to top'}
    onclick={() => onMove(place === 'top' ? 'bottom' : 'top')}
  >
    {#snippet icon()}{#if place === 'top'}<ArrowDownToLine />{:else}<ArrowUpToLine />{/if}{/snippet}
  </Button>
  <Button variant="ghost" aria-label="Hide the macro bar" title="Hide the macro bar" onclick={onHide}>
    {#snippet icon()}<X />{/snippet}
  </Button>
</div>

<style>
  .macrobar {
    display: flex;
    align-self: stretch;
    gap: var(--space-1);
    align-items: center;
    padding: var(--space-1) var(--space-2);
    background: var(--bg-000);
    min-width: 0;
  }

  .macrobar--top {
    border-bottom: 1px solid var(--border-100);
  }

  .macrobar--bottom {
    border-top: 1px solid var(--border-100);
  }

  /* Only the macros scroll; the bar's own controls stay in sight. */
  .list {
    display: flex;
    flex: 1;
    min-width: 0;
    gap: var(--space-1);
    overflow-x: auto;
    scrollbar-width: none; /* strip.ts */
    padding: var(--space-1);
  }

  .list :global(.lr-btn) {
    flex: none;
  }

  .pin {
    display: inline-flex;
    color: var(--ink-200);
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
