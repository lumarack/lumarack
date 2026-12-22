<!--
  Asks before the user leaves while recovery codes are being made or shown:
  in-app links, Log out, the password form and the page itself.
-->
<script lang="ts">
  import { beforeNavigate } from '$app/navigation';
  import { onMount } from 'svelte';
  import { getShell } from '../shell';

  let { message }: { message: string } = $props();

  const shell = getShell();
  let mounted = false;

  function beforeUnload(event: BeforeUnloadEvent) {
    event.preventDefault();
  }

  // In-app links; leaving the page itself is beforeUnload's. The router
  // drops this hook when the component goes.
  beforeNavigate((navigation) => {
    if (mounted && navigation.type !== 'leave' && !window.confirm(message)) navigation.cancel();
  });

  onMount(() => {
    mounted = true;
    const release = shell?.holdLeave?.(message);
    return () => {
      mounted = false;
      release?.();
    };
  });
</script>

<svelte:window onbeforeunload={beforeUnload} />
