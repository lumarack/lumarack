<!--
  Reconnecting a serial pane tied to a prod host (T10.5b2): the host name is
  typed exactly again before the port opens, as in the picker. Asked every
  time a prod-tied serial pane connects.
-->
<script lang="ts">
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import type { Environment } from '../types';

  interface Props {
    hostName: string;
    environment: Environment | null;
    /** The port's label. */
    port: string;
    onConfirm: () => void;
    onClose: () => void;
  }

  let { hostName, environment, port, onConfirm, onClose }: Props = $props();

  let typed = $state('');
  // Exact and case-sensitive; an empty name never confirms.
  const confirmed = $derived(hostName !== '' && typed === hostName);

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (confirmed) onConfirm();
  }
</script>

<Dialog title="Open serial port on prod host {hostName}?" {onClose}>
  <form class="lr-dialog__form" onsubmit={submit}>
    <p class="lr-dialog__body">
      <EnvironmentTag {environment} />
      <Badge status="unknown" label="Serial" />
      <span class="mono-small">{port}</span>
    </p>
    <Input
      label="Type the host name to confirm"
      help="Type {hostName} exactly."
      mono
      autocomplete="off"
      spellcheck={false}
      bind:value={typed}
    />
    <div class="lr-dialog__actions">
      <Button onclick={onClose}>Cancel</Button>
      <Button type="submit" variant="danger" disabled={!confirmed}>Open serial port</Button>
    </div>
  </form>
</Dialog>
