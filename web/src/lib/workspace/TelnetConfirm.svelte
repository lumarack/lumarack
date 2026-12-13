<!--
  Opening Telnet on a prod host (T9.7 Decision 7): the dialog repeats the
  cleartext warning and needs the host name typed exactly before Open is
  enabled. It is asked every time a Telnet terminal opens on prod: a new
  pane, a split, Reconnect and Connect.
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
    /** The Telnet target's address:port. */
    address: string;
    onConfirm: () => void;
    onClose: () => void;
  }

  let { hostName, environment, address, onConfirm, onClose }: Props = $props();

  let typed = $state('');
  // Exact and case-sensitive, as for power actions; an empty name never confirms.
  const confirmed = $derived(hostName !== '' && typed === hostName);

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (confirmed) onConfirm();
  }
</script>

<Dialog title="Open Telnet on prod host {hostName}?" {onClose}>
  <form class="lr-dialog__form" onsubmit={submit}>
    <p class="lr-dialog__body">
      <EnvironmentTag {environment} />
      <Badge status="warn" label="Telnet, unencrypted" />
      <span class="mono-small">{address}</span>
    </p>
    <p class="lr-dialog__body">
      Telnet is unencrypted. Anything you type, including passwords, can be read on the network. The device's identity
      is not checked.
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
      <Button type="submit" variant="danger" disabled={!confirmed}>Open Telnet</Button>
    </div>
  </form>
</Dialog>
