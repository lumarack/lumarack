<!--
  The server records this terminal: a small orange dot with "R". It pulses
  for a moment when it appears, then stays still.
-->
<script module lang="ts">
  export const pulseMs = 4000;
</script>

<script lang="ts">
  import { onMount } from 'svelte';

  let pulsing = $state(true);
  onMount(() => {
    const timer = setTimeout(() => (pulsing = false), pulseMs);
    return () => clearTimeout(timer);
  });
</script>

<span class="lr-recmark" class:lr-recmark--pulse={pulsing} title="Recording">
  <span aria-hidden="true">R</span>
  <span class="lr-visually-hidden">Recording</span>
</span>
