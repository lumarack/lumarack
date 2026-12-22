<!--
  A QR code drawn as SVG in the page: nothing is fetched and no image URL
  holds what it encodes. It stays dark on light in both themes, as scanners
  need, by taking the light theme's tokens.
-->
<script lang="ts">
  import { encodeQR } from './qr';

  let { text, label }: { text: string; label: string } = $props();

  /** The quiet zone the standard asks for, in modules. */
  const quiet = 4;
  const matrix = $derived(encodeQR(text));
  const path = $derived(
    (matrix ?? [])
      .flatMap((row, y) => row.map((dark, x) => (dark ? `M${x + quiet} ${y + quiet}h1v1h-1z` : '')))
      .join(''),
  );
</script>

{#if matrix}
  <div class="qr" data-theme="light">
    <svg viewBox="0 0 {matrix.length + 2 * quiet} {matrix.length + 2 * quiet}" role="img" aria-label={label} shape-rendering="crispEdges">
      <path d={path} />
    </svg>
  </div>
{/if}

<style>
  .qr {
    width: 14rem;
    max-width: 100%;
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-md);
  }

  svg {
    display: block;
    width: 100%;
  }

  path {
    fill: var(--ink-100);
  }
</style>
