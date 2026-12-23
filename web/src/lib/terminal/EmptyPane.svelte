<!-- An empty pane of a layout (R0.10): choose a host for it, or close it. It is never saved. -->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import type { MenuItem } from '../components/Menu.svelte';
  import MenuButton from '../components/MenuButton.svelte';

  interface Props {
    /** Absent where no host can be chosen (a pop-out). */
    onChoose?: () => void;
    onClose: () => void;
    /** The shells of this computer (R0.11); absent unless local terminals are on. */
    localItems?: () => MenuItem[];
  }

  let { onChoose, onClose, localItems }: Props = $props();
</script>

<section class="empty" aria-label="Empty pane">
  <p class="small">Empty pane</p>
  <div>
    {#if onChoose}<Button variant="primary" onclick={onChoose}>Choose host</Button>{/if}
    {#if localItems}<MenuButton label="Local terminal" items={localItems} />{/if}
    <Button onclick={onClose}>Close</Button>
  </div>
</section>

<style>
  .empty {
    display: flex;
    flex: 1;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: var(--space-2);
    min-width: 0;
    background: var(--bg-000);
    color: var(--ink-200);
    overflow: auto;
  }

  p {
    margin: 0;
  }

  div {
    display: flex;
    flex-wrap: wrap;
    justify-content: center;
    gap: var(--space-2);
  }
</style>
