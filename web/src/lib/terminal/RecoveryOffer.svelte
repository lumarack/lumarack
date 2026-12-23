<!-- "Recover previous session" (R0.10, T103): what would open, and only a click opens it. -->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import LocalBadges from '../local/LocalBadges.svelte';
  import type { Recovery } from './recovery.svelte';

  let { recovery }: { recovery: Recovery } = $props();
</script>

{#if recovery.offer}
  {@const offer = recovery.offer}
  <section class="offer" aria-label="Recover previous session">
    <h2 class="label">Recover previous session</h2>
    <p class="small">
      Each pane opens a new session: programs that were running cannot be brought back. Telnet and serial consoles on prod hosts
      wait for Reconnect.
    </p>
    <ul class="small" aria-label="Previous panes">
      {#each offer.panes as p, i (i)}
        <li>
          <span class="name">{p.name}</span>
          {#if p.local}<LocalBadges />{:else}<EnvironmentTag environment={p.environment} />{/if}
          <span class="mono-small muted">{p.detail}</span>
        </li>
      {/each}
    </ul>
    {#if offer.dropped.length > 0}
      <p class="small">Left out:</p>
      <ul class="small" aria-label="Left out">
        {#each offer.dropped as d, i (i)}<li>{d}</li>{/each}
      </ul>
    {/if}
    <div class="actions">
      <Button variant="primary" disabled={recovery.busy || offer.panes.length === 0} onclick={() => void recovery.recover()}>Recover</Button>
      <Button onclick={() => recovery.dismiss()}>Dismiss</Button>
    </div>
  </section>
{/if}

<style>
  .offer {
    align-self: stretch;
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-3);
    background: var(--bg-100);
    color: var(--ink-100);
    border-bottom: 1px solid var(--border-100);
  }

  h2,
  p {
    margin: 0;
  }

  ul {
    margin: 0;
    padding: 0;
    list-style: none;
    max-height: 10rem;
    overflow-y: auto;
  }

  li {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }

  .name {
    overflow-wrap: anywhere;
  }

  .muted {
    color: var(--ink-200);
  }

  .actions {
    display: flex;
    gap: var(--space-2);
  }
</style>
