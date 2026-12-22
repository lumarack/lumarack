<!--
  The Hosts page (route /). It is mounted here, beside the routed page, on the
  first visit and stays mounted, hidden, so that open terminals survive visits
  to other pages. The app shell destroys it at sign-out, another user and Lock.
-->
<script lang="ts">
  import { page } from '$app/state';
  import Workspace from './Workspace.svelte';

  const active = $derived(page.url.pathname === '/');
  let visited = $state(false);
  $effect.pre(() => {
    if (active) visited = true;
  });
</script>

{#if visited}
  <div class="hosts" hidden={!active}>
    <Workspace {active} />
  </div>
{/if}

<style>
  .hosts {
    display: contents;
  }

  .hosts[hidden] {
    display: none;
  }
</style>
