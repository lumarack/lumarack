<!-- What can be done with the chosen hosts (R0.10), shown while any are. -->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import { maxChosen, type Chosen } from './chosen.svelte';

  interface Props {
    chosen: Chosen;
    onEdit: () => void;
  }

  let { chosen, onEdit }: Props = $props();
  const hosts = $derived(chosen.size === 1 ? 'host' : 'hosts');
</script>

{#if chosen.size > 0}
  <div class="bulk">
    <span class="small" role="status">
      {chosen.size} {hosts} chosen{chosen.full ? `. At most ${maxChosen} can be edited at once.` : ''}
    </span>
    <Button variant="primary" onclick={onEdit}>Edit {chosen.size} {hosts}…</Button>
    <Button variant="ghost" onclick={() => chosen.clear()}>Clear choice</Button>
  </div>
{/if}

<style>
  .bulk {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
    position: sticky;
    bottom: 0;
    padding: var(--space-2) 0;
    background: var(--bg-100);
    border-top: 1px solid var(--border-100);
  }
</style>
