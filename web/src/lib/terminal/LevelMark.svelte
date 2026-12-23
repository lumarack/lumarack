<!-- A high or critical statistic, said by an icon and a word (R0.12). Nothing while it is fine. -->
<script lang="ts">
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import OctagonAlert from '@lucide/svelte/icons/octagon-alert';
  import { levelWords, type Level } from './stats';

  let { level }: { level: Level } = $props();
</script>

{#if level !== 'ok'}
  <span class="level level--{level} small">
    {#if level === 'crit'}<OctagonAlert size={14} aria-hidden="true" />{:else}<TriangleAlert size={14} aria-hidden="true" />{/if}
    {levelWords[level]}
  </span>
{/if}

<style>
  .level {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
    color: var(--ink-100);
    font-weight: 600;
  }

  .level--warn :global(svg) {
    color: var(--status-warn);
  }

  .level--crit :global(svg) {
    color: var(--status-crit);
  }
</style>
