<!--
  The larger graph of one statistic in the detail view (R0.12), over the
  samples the page already keeps. The pointer reads a single sample; the line
  under it says the range in words.
-->
<script lang="ts">
  import { historyText, samples } from './stats';

  interface Props {
    what: string;
    values: (number | null)[];
    /** The top of the scale; the series' own highest when left out. */
    max?: number;
    text: (v: number) => string;
  }

  let { what, values, max, text }: Props = $props();

  const height = 64;
  const top = $derived(max ?? Math.max(1, ...values.map((v) => v ?? 0)));
  const x = (i: number) => samples - values.length + i;
  const y = (v: number) => height - 2 - (Math.min(v, top) / top) * (height - 4);
  const points = $derived(values.flatMap((v, i) => (v === null ? [] : [`${x(i)},${y(v).toFixed(1)}`])).join(' '));
  /** The sample under the pointer, as an index into values. */
  let at = $state<number | null>(null);
  const read = $derived.by(() => {
    const v = at === null ? null : values[at];
    if (at === null || v === null || v === undefined) return '';
    const back = values.length - 1 - at;
    return `${back === 0 ? 'Latest' : `${back} sample${back === 1 ? '' : 's'} ago`}: ${text(v)}`;
  });

  function move(e: PointerEvent) {
    const box = (e.currentTarget as Element).getBoundingClientRect();
    const i = Math.round(((e.clientX - box.left) / box.width) * samples) - (samples - values.length);
    at = Number.isFinite(i) && values.length > 0 ? Math.min(Math.max(i, 0), values.length - 1) : null;
  }
</script>

<figure>
  <span class="scale small">{text(top)}</span>
  <svg
    viewBox="0 0 {samples} {height}"
    preserveAspectRatio="none"
    role="img"
    aria-label={historyText(what, values, text)}
    onpointermove={move}
    onpointerleave={() => (at = null)}
  >
    <line class="grid" x1="0" y1="2" x2={samples} y2="2" />
    <line class="grid" x1="0" y1={height / 2} x2={samples} y2={height / 2} />
    <line class="base" x1="0" y1={height - 2} x2={samples} y2={height - 2} />
    {#if read && at !== null}<line class="cursor" x1={x(at)} y1="0" x2={x(at)} y2={height} />{/if}
    <polyline {points} />
  </svg>
  <figcaption class="small">{read || historyText(what, values, text)}</figcaption>
</figure>

<style>
  figure {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: 0;
  }

  .scale,
  figcaption {
    color: var(--ink-200);
    font-variant-numeric: tabular-nums;
  }

  svg {
    width: 100%;
    height: 4rem;
    color: var(--ink-100);
  }

  polyline,
  line {
    fill: none;
    stroke: currentColor;
    stroke-width: 2;
    vector-effect: non-scaling-stroke;
  }

  .grid,
  .base,
  .cursor {
    stroke: var(--border-100);
    stroke-width: 1;
  }

  .base,
  .cursor {
    stroke: var(--border-200);
  }
</style>
