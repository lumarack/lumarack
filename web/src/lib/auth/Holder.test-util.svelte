<script lang="ts">
  import { onDestroy } from 'svelte';
  import { getShell } from '../shell';

  const stop = getShell()?.holdLeave?.('Leave without saving the codes?');
  onDestroy(() => stop?.());
</script>

<p>Recovery codes shown</p>
