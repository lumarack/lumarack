<!--
  Chooses a host for a page of its own, or for the place beside the page on
  show (R0.18), where the hosts that are open already have a button each.
-->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import HostPicker from '../hosts/HostPicker.svelte';
  import type { HostPage, HostPages } from './host-pages.svelte';

  interface Props {
    workspace: string;
    pages: HostPages;
    beside: boolean;
    /** page: the open one that was meant; a host may be open over two addresses. */
    onChosen: (h: { id: string; name: string }, page?: HostPage) => void;
    onClose: () => void;
  }

  let { workspace, pages, beside, onChosen, onClose }: Props = $props();

  const here = $derived(pages.page);
  const open = $derived(beside ? pages.list.filter((p) => p !== here && p.workspace === workspace && p.hostId !== here?.hostId) : []);
</script>

<Dialog title={beside && here ? `Show beside ${here.hostName}` : 'Open a host'} {onClose} wide dirty={false}>
  <div class="lr-dialog__form">
    {#if beside}
      <p class="lr-dialog__body">Both hosts show the same section. Each keeps its own sudo and asks for itself before a change.</p>
    {/if}
    <HostPicker
      {workspace}
      label="Find a host"
      onPick={(h) => onChosen({ id: h.id, name: h.name })}
      unfit={(h) => (beside && h.id === here?.hostId ? 'On show already' : '')}
    />
    {#if open.length}
      <div class="open">
        <span class="label" id="open-hosts">Open already</span>
        <ul aria-labelledby="open-hosts">
          {#each open as p (p.id)}
            <li><Button onclick={() => onChosen({ id: p.hostId, name: p.hostName }, p)}
                >{p.hostName}{#if open.some((q) => q !== p && q.hostName === p.hostName)}{' '}<span class="mono-small">{p.endpoint}</span>{/if} <EnvironmentTag environment={p.environment} /></Button></li>
          {/each}
        </ul>
      </div>
    {/if}
    <div class="lr-dialog__actions"><Button onclick={onClose}>Cancel</Button></div>
  </div>
</Dialog>

<style>
  .open {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  ul {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    list-style: none;
  }
</style>
