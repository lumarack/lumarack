<!-- An empty pane chooses its host (R0.10). A grid of panes is MultiScreen's. -->
<script lang="ts">
  import { onMount } from 'svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import HostChooser from './HostChooser.svelte';
  import type { HostOption, PaneHosts } from './pane-hosts';

  interface Props {
    hosts: PaneHosts;
    onApply: (hostId: string) => void;
    onClose: () => void;
  }

  let { hosts, onApply, onClose }: Props = $props();

  let chosen = $state<string[]>([]);
  let list = $state<HostOption[] | null>(null);
  let complete = $state(true);

  onMount(async () => {
    const got = await hosts.load();
    list = got.hosts;
    complete = got.complete;
  });

  function apply(e: SubmitEvent) {
    e.preventDefault();
    if (chosen[0]) onApply(chosen[0]);
  }
</script>

<Dialog title="Choose a host" {onClose}>
  <form class="lr-dialog__form" onsubmit={apply}>
    {#if list === null}
      <p class="small" role="status">Loading hosts…</p>
    {:else}
      {#if !complete}<p class="small">Not every host is listed here.</p>{/if}
      <HostChooser hosts={list} bind:chosen max={1} />
    {/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose}>Cancel</Button>
      <Button type="submit" variant="primary" disabled={chosen.length === 0} disabledReason="Choose a host first.">Open</Button>
    </div>
  </form>
</Dialog>
