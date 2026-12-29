<!--
  Opening a BMC panel: production asks first, a blocked new tab shows the
  link to click instead (valid for 30 seconds), and a refusal shows the
  server's message. The host's environment is always shown.
-->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { Environment } from '../types';

  interface Props {
    hostName: string;
    address: string;
    environment: Environment | null;
    phase: 'confirm' | 'blocked' | 'error';
    url?: string;
    error?: string;
    /** The card's own address, without Lumarack. */
    direct?: boolean;
    onConfirm: () => void;
    /** Opens the card's own address instead, where that is possible. */
    onDirect?: () => void;
    onClose: () => void;
    /** Shows the endpoint's certificate, when the panel was refused for it. */
    onShowPin?: () => void;
  }

  let { hostName, address, environment, phase, url = '', error = '', direct = false, onConfirm, onDirect, onClose, onShowPin }: Props = $props();

  const title = $derived(phase === 'confirm' ? `Open the BMC ${direct ? 'itself' : 'panel'} of prod host ${hostName}?` : `BMC panel of ${hostName}`);
</script>

<Dialog {title} {onClose}>
  <div class="lr-dialog__form">
    <p class="lr-dialog__body"><EnvironmentTag {environment} /> <span class="mono-small">{address}</span></p>
    {#if phase === 'confirm'}
      <p class="lr-dialog__body">The panel opens in a new tab and acts on a production host.{direct ? ' It opens without Lumarack; you log in there yourself.' : ''}</p>
      {#if onDirect}<p class="lr-dialog__body"><strong>Open directly</strong> opens the card's own address in your browser, without Lumarack. You log in there yourself, and nothing checks the card's certificate but your browser.</p>{/if}
    {:else if phase === 'blocked'}
      <p class="lr-dialog__body">The browser blocked the new tab. Open the panel with this link{direct ? '' : ' within 30 seconds'}:</p>
      <p class="lr-dialog__body">
        <a href={url} target="_blank" rel="noopener noreferrer" onclick={onClose}>Open the BMC panel of {hostName}</a>
      </p>
    {:else}
      <p class="lr-field__error" role="alert">{error}</p>
    {/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose}>{phase === 'confirm' ? 'Cancel' : 'Close'}</Button>
      {#if phase === 'error' && onShowPin}<Button variant="primary" onclick={onShowPin}>Show certificate</Button>{/if}
      {#if phase === 'confirm' && onDirect}<Button onclick={onDirect}>Open directly</Button>{/if}
      {#if phase === 'confirm'}<Button variant="danger" onclick={onConfirm}>Open panel</Button>{/if}
    </div>
  </div>
</Dialog>
