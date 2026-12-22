<script lang="ts">
  import '../../../design/tokens.css';
  import '../../../design/components.css';
  import favicon from '../../../assets/logo/favicon.svg';
  import AppShell from '../lib/auth/AppShell.svelte';
  import HostsScreen from '../lib/workspace/HostsScreen.svelte';
  import type { Snippet } from 'svelte';

  let { children }: { children: Snippet } = $props();
</script>

<svelte:head>
  <title>Lumarack</title>
  <link rel="icon" href={favicon} type="image/svg+xml" />
</svelte:head>

<AppShell>
  <HostsScreen />
  {@render children()}
</AppShell>

<style>
  :global(html, body) {
    margin: 0;
    height: 100%;
  }

  :global(body) {
    background: var(--bg-000);
    color: var(--ink-100);
    font-family: var(--font-sans);
  }

  :global(.app) {
    height: 100%;
  }

  /* SvelteKit's route announcer hides itself with an inline style, which the
     CSP blocks (style-src 'self'); hide it the same way from the stylesheet. */
  :global(#svelte-announcer) {
    position: absolute;
    left: 0;
    top: 0;
    clip: rect(0 0 0 0);
    clip-path: inset(50%);
    overflow: hidden;
    white-space: nowrap;
    width: 1px;
    height: 1px;
  }
</style>
