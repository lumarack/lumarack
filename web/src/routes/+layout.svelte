<script lang="ts">
  import '../../../design/tokens.css';
  import '../../../design/components.css';
  import favicon from '../../../assets/logo/favicon.svg';
  import lockupDark from '../../../assets/logo/lumarack-lockup-dark.svg';
  import lockupLight from '../../../assets/logo/lumarack-lockup-light.svg';
  import type { Snippet } from 'svelte';

  let { children }: { children: Snippet } = $props();
</script>

<svelte:head>
  <title>Lumarack</title>
  <link rel="icon" href={favicon} type="image/svg+xml" />
</svelte:head>

<div class="shell">
  <header class="topbar">
    <picture>
      <source srcset={lockupDark} media="(prefers-color-scheme: dark)" />
      <img class="lockup" src={lockupLight} alt="Lumarack" />
    </picture>
  </header>
  {@render children()}
</div>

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

  .shell {
    display: flex;
    flex-direction: column;
    height: 100%;
  }

  .topbar {
    display: flex;
    align-items: center;
    padding: var(--space-2) var(--space-4);
    border-bottom: 1px solid var(--border-100);
    background: var(--bg-100);
  }

  /* The lockup scales with the type scale rather than a fixed pixel size. */
  .lockup {
    display: block;
    height: 1.5rem;
    width: auto;
  }
</style>
