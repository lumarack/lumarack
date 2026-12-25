<!--
  A short mark in a tab: an icon, with a short word where one helps. The full
  words are its tooltip and what a screen reader says.
-->
<script lang="ts">
  import type { Component } from 'svelte';

  interface Props {
    icon: Component<{ size?: number; 'aria-hidden'?: 'true' }>;
    name: string;
    short?: string;
    /** The icon takes the warning colour. */
    warn?: boolean;
  }

  let { icon: Icon, name, short, warn = false }: Props = $props();
</script>

<span class="lr-tabmark" class:lr-tabmark--warn={warn} title={name}>
  <Icon size={16} aria-hidden="true" />
  {#if short}<span aria-hidden="true">{short}</span>{/if}
  <span class="lr-visually-hidden">{name}</span>
</span>
