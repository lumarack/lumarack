<!-- Untrusted text as text nodes, with what cannot be seen written out. -->
<script lang="ts">
  import { visible } from './answer';

  let { text, code = false }: { text: string; code?: boolean } = $props();
</script>

{#each visible(text, code) as s, i (i)}{#if s.marked}<mark class="hidden-char">{s.text}</mark>{:else}{s.text}{/if}{/each}

<style>
  .hidden-char {
    background: var(--bg-200);
    color: var(--ink-100);
    border: 1px solid var(--status-warn);
    border-radius: var(--radius-sm);
  }
</style>
