<!--
  The header of a page: its icon and name, one line saying what it is for,
  any page-wide controls, and its main action last, on the right. compact is
  for a window that gives its room to terminals.
-->
<script lang="ts">
  import type { Component, Snippet } from 'svelte';

  interface Props {
    title: string;
    icon: Component<{ 'aria-hidden'?: 'true' }>;
    description?: string;
    compact?: boolean;
    /** Page-wide controls, such as the workspace picker. */
    children?: Snippet;
    /** The page's main action. */
    action?: Snippet;
  }

  let { title, icon: Icon, description = '', compact = false, children, action }: Props = $props();
</script>

<header class="lr-pagehead" class:lr-pagehead--compact={compact}>
  <div class="lr-pagehead__title">
    <span class="lr-pagehead__icon"><Icon aria-hidden="true" /></span>
    <div class="lr-pagehead__text">
      <h1 class={compact ? 'label' : 'heading-1'}>{title}</h1>
      {#if description}<p class="lr-pagehead__description">{description}</p>{/if}
    </div>
  </div>
  {@render children?.()}
  {#if action}<div class="lr-pagehead__action">{@render action()}</div>{/if}
</header>
