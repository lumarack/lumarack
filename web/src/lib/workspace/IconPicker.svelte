<!--
  The choice of a host's icon (R0.10): a labelled select, so that keyboard
  and screen readers work as for any field, with the icon drawn beside it.
  "Detected or default" sends no icon, and the one the SSH server suggests
  (or a plain server) is used.
-->
<script lang="ts">
  import HostIcon from './HostIcon.svelte';
  import { hostIcons } from './host-icons';

  interface Props {
    value: string;
    /** The icon detected from the SSH server, drawn while none is chosen. */
    detected?: string;
  }

  let { value = $bindable(''), detected = '' }: Props = $props();

  const uid = $props.id();
</script>

<div class="lr-field">
  <label class="lr-field__label" for="{uid}-icon">Icon</label>
  <span class="picker">
    <HostIcon icon={value} {detected} size={20} />
    <select id="{uid}-icon" class="lr-input" bind:value>
      <option value="">Detected or default</option>
      {#each hostIcons as i (i.id)}<option value={i.id}>{i.label}</option>{/each}
    </select>
  </span>
</div>

<style>
  .picker {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .picker select {
    flex: 1;
    min-width: 0;
  }
</style>
