<!--
  A share of a whole as a bar (R0.12). The fill takes the warning or critical
  colour; the level is also said in words beside it, never by colour alone.
  The width is an SVG attribute: the page's CSP blocks inline styles.
-->
<script lang="ts">
  import type { Level } from './stats';

  let { value, level, label }: { value: number; level: Level; label: string } = $props();
</script>

<svg
  class="meter meter--{level}"
  viewBox="0 0 100 8"
  preserveAspectRatio="none"
  role="meter"
  aria-label={label}
  aria-valuemin="0"
  aria-valuemax="100"
  aria-valuenow={value}
>
  <rect class="track" width="100" height="8" />
  <rect class="fill" width={Math.min(Math.max(value, 0), 100)} height="8" />
</svg>

<style>
  .meter {
    width: 4rem;
    height: var(--space-2);
    flex: none;
    overflow: hidden;
    border-radius: var(--radius-full);
    color: var(--ink-100);
  }

  .track {
    fill: var(--border-100);
  }

  .fill {
    fill: currentColor;
  }

  .meter--warn {
    color: var(--status-warn);
  }

  .meter--crit {
    color: var(--status-crit);
  }
</style>
