<!--
  Opening a VNC screen on a prod host (R0.11): the host name is typed
  exactly, every time.
-->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import type { Environment } from '../types';

  interface Props {
    what: string;
    hostName: string;
    environment: Environment | null;
    address: string;
    onConfirm: () => void;
    onClose: () => void;
  }

  let { what, hostName, environment, address, onConfirm, onClose }: Props = $props();

  let typed = $state('');
  const confirmed = $derived(hostName !== '' && typed === hostName);

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (confirmed) onConfirm();
  }
</script>

<Dialog title="Open {what} on prod host {hostName}?" {onClose}>
  <form class="lr-dialog__form" onsubmit={submit}>
    <p class="lr-dialog__body">
      <EnvironmentTag {environment} />
      <span class="mono-small">{address}</span>
    </p>
    <p class="lr-dialog__body">You will see and control the screen of a production host.</p>
    <Input
      label="Type the host name to confirm"
      help="Type {hostName} exactly."
      mono
      data-transient
      autocomplete="off"
      spellcheck={false}
      bind:value={typed}
    />
    <div class="lr-dialog__actions">
      <Button onclick={onClose}>Cancel</Button>
      <Button type="submit" variant="danger" disabled={!confirmed}>Open {what}</Button>
    </div>
  </form>
</Dialog>
