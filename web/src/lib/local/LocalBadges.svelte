<!--
  What marks a local terminal (R0.11) in words: it runs on this computer,
  not on a server, and as administrator when the app is elevated. Never an
  environment tag: prod, staging and lab colours mean hosts.
-->
<script lang="ts">
  import Badge from '../components/Badge.svelte';

  let { elevated = false }: { elevated?: boolean } = $props();
</script>

<Badge status="unknown" label="This computer" />
{#if elevated}
  <Badge status="warn" label="Administrator" />
{/if}
