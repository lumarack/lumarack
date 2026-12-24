<!--
  "Move to own tab" and "Unsplit all" in the header of a split tab's pane
  (R0.14 A7). A blocked one stays focusable and says why.
-->
<script module lang="ts">
  export interface OwnTab {
    /** Why the action cannot run now, or ''. */
    moveBlocked: string;
    unsplitBlocked: string;
    moveOut: () => void;
    unsplit: () => void;
  }
</script>

<script lang="ts">
  import ExternalLink from '@lucide/svelte/icons/external-link';
  import Ungroup from '@lucide/svelte/icons/ungroup';

  let { ownTab, name }: { ownTab: OwnTab; name: string } = $props();
</script>

<button
  type="button"
  class="act"
  aria-label="Move to own tab: pane on {name}"
  title={ownTab.moveBlocked || 'Move to own tab'}
  aria-disabled={ownTab.moveBlocked ? 'true' : undefined}
  onclick={ownTab.moveOut}
>
  <ExternalLink size={16} aria-hidden="true" />
</button>
<button
  type="button"
  class="act"
  aria-label="Unsplit all: every pane of this tab to its own tab"
  title={ownTab.unsplitBlocked || 'Unsplit all'}
  aria-disabled={ownTab.unsplitBlocked ? 'true' : undefined}
  onclick={ownTab.unsplit}
>
  <Ungroup size={16} aria-hidden="true" />
</button>

<style>
  .act {
    display: inline-flex;
    padding: var(--space-1);
    border: none;
    background: none;
    color: var(--ink-200);
    cursor: pointer;
    border-radius: var(--radius-md);
  }

  .act:hover {
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .act:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .act[aria-disabled='true'] {
    cursor: not-allowed;
  }
</style>
