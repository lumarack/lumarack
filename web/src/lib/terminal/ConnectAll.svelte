<!--
  Connect all (T9.2d): a restored layout's panes wait disconnected. This
  lists their hosts, prod first and marked, and connects them only on the
  confirming click. Each pane then opens its normal, audited connection.
-->
<script lang="ts">
  import Plug from '@lucide/svelte/icons/plug';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { TerminalTabs } from './tabs.svelte';

  let { tabs }: { tabs: TerminalTabs } = $props();

  let asking = $state(false);
  // Telnet (T9.7) and serial (T10.5b2) panes connect one by one, through their own prod confirmation,
  // and local terminals and VNC and RDP screens (R0.11, R0.19D) one by one, on their own click.
  const waiting = $derived(
    tabs.panes.filter((p) => p.disconnected && p.kind !== 'telnet' && p.kind !== 'serial' && p.kind !== 'local' && p.kind !== 'vnc' && p.kind !== 'rdp'),
  );
  /** Each host once, prod first. */
  const hosts = $derived.by(() => {
    const seen = new Map<string, (typeof waiting)[number]>();
    for (const p of waiting) if (!seen.has(`${p.workspace}/${p.hostId}`)) seen.set(`${p.workspace}/${p.hostId}`, p);
    return [...seen.values()].sort((a, b) => Number(b.environment === 'prod') - Number(a.environment === 'prod'));
  });
  const prod = $derived(hosts.some((h) => h.environment === 'prod'));

  function connect() {
    asking = false;
    for (const p of waiting) tabs.reconnect(p.id);
  }
</script>

{#if waiting.length > 1}
  <Button onclick={() => (asking = true)}>{#snippet icon()}<Plug />{/snippet}Connect all ({waiting.length})</Button>
{/if}

{#if asking}
  <Dialog title="Connect {waiting.length} panes?" onClose={() => (asking = false)}>
    <p class="lr-dialog__body">
      Each pane opens its own connection to its host{prod ? ', production included' : ''}:
    </p>
    <ul class="hosts small">
      {#each hosts as h (`${h.workspace}/${h.hostId}`)}
        <li>{h.hostName} <EnvironmentTag environment={h.environment} /></li>
      {/each}
    </ul>
    <div class="lr-dialog__actions">
      <Button onclick={() => (asking = false)}>Cancel</Button>
      <Button variant={prod ? 'danger' : 'primary'} onclick={connect}>Connect {waiting.length} panes</Button>
    </div>
  </Dialog>
{/if}

<style>
  .hosts {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: 0 0 var(--space-4);
    padding: 0;
    list-style: none;
  }

  li {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
  }
</style>
