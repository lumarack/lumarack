<!--
  A small history graph (R0.10): one series, oldest first. It stands beside
  the value it belongs to, so it needs no legend, and it has its own words.
-->
<script lang="ts">
  import { samples } from './stats';

  interface Props {
    /** What the graph says to a screen reader. */
    label: string;
    values: (number | null)[];
    /** The top of the scale; the series' own highest when left out. */
    max?: number;
  }

  let { label, values, max }: Props = $props();

  const height = 20;
  const top = $derived(max ?? Math.max(1, ...values.map((v) => v ?? 0)));
  /** Points from the right edge, so the newest is always at the end; unknown samples are left out. */
  const points = $derived(
    values
      .flatMap((v, i) =>
        v === null ? [] : [`${samples - values.length + i},${(height - 1 - (Math.min(v, top) / top) * (height - 2)).toFixed(1)}`],
      )
      .join(' '),
  );
</script>

<svg class="spark" viewBox="0 0 {samples} {height}" preserveAspectRatio="none" role="img" aria-label={label}>
  <line x1="0" y1={height - 0.5} x2={samples} y2={height - 0.5} class="base" />
  <polyline {points} />
</svg>

<style>
  .spark {
    width: 5rem;
    height: var(--space-5);
    flex: none;
    color: var(--ink-200);
  }

  polyline,
  line {
    fill: none;
    stroke: currentColor;
    stroke-width: 1.5;
    vector-effect: non-scaling-stroke;
  }

  .base {
    stroke: var(--border-200);
    stroke-width: 1;
  }
</style>
