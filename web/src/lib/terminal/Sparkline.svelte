<!--
  A small history graph (R0.10): one or two series of one measure, oldest
  first. The second is dashed, so colour never carries the difference; the
  values stay as text beside it, and the graph has its own words.
-->
<script lang="ts">
  import { samples } from './stats';

  interface Props {
    /** What the graph says to a screen reader. */
    label: string;
    values: (number | null)[];
    /** A second series, drawn dashed. */
    second?: (number | null)[];
    /** The top of the scale; the series' own highest when left out. */
    max?: number;
    tone: 'cpu' | 'memory' | 'network';
  }

  let { label, values, second, max, tone }: Props = $props();

  const height = 16;
  const top = $derived(max ?? Math.max(1, ...values.map((v) => v ?? 0), ...(second ?? []).map((v) => v ?? 0)));
  /** Points from the right edge, so the newest is always at the end; unknown samples are left out. */
  const points = (series: (number | null)[]) =>
    series
      .flatMap((v, i) =>
        v === null ? [] : [`${samples - series.length + i},${(height - 1 - (Math.min(v, top) / top) * (height - 2)).toFixed(1)}`],
      )
      .join(' ');
</script>

<svg class="spark spark--{tone}" viewBox="0 0 {samples} {height}" preserveAspectRatio="none" role="img" aria-label={label}>
  <line x1="0" y1={height - 0.5} x2={samples} y2={height - 0.5} class="base" />
  <polyline points={points(values)} />
  {#if second}<polyline class="second" points={points(second)} />{/if}
</svg>

<style>
  .spark {
    width: 4rem;
    height: var(--space-4);
    flex: none;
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

  .second {
    stroke-dasharray: 3 2;
  }

  .spark--cpu {
    color: var(--focus);
  }

  .spark--memory {
    color: var(--accent-text);
  }

  .spark--network {
    color: var(--ink-100);
  }
</style>
