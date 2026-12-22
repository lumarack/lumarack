<!--
  What a list or page says while it has nothing to show: what is empty, what
  to do about it, and the button that does it where there is one.
-->
<script lang="ts">
  import type { Component, Snippet } from 'svelte';

  interface Props {
    text: string;
    icon: Component<{ 'aria-hidden'?: 'true' }>;
    /** Makes text the heading of an otherwise empty view. */
    heading?: boolean;
    /** What to do next. */
    children?: Snippet;
    action?: Snippet;
  }

  let { text, icon: Icon, heading = false, children, action }: Props = $props();
</script>

<div class="lr-empty">
  <span class="lr-empty__icon"><Icon aria-hidden="true" /></span>
  {#if heading}
    <h1 class="heading-2 lr-empty__title">{text}</h1>
  {:else}
    <p class="lr-empty__title">{text}</p>
  {/if}
  {#if children}<p class="lr-empty__hint">{@render children()}</p>{/if}
  {@render action?.()}
</div>
