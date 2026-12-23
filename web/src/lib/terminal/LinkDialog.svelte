<!--
  A link a user Ctrl or Cmd clicked in terminal output (R0.10, T100): the
  real address, with hidden characters escaped, then Open, Copy or Cancel.
-->
<script lang="ts">
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { escapeControls } from '../runs/text';
  import { getShell } from '../shell';
  import type { Link } from './links';

  let { link, onClose }: { link: Link; onClose: () => void } = $props();

  const api = getApi();
  const desktop = getShell()?.webview?.() ?? getShell()?.desktop?.() ?? false;
  let error = $state('');
  let copied = $state(false);

  async function open() {
    if (link.refused) return;
    if (desktop) {
      const res = await api.send<undefined>('POST', '/api/desktop/open-link', { url: link.href });
      if (!res.ok) {
        error = res.message;
        return;
      }
    } else window.open(link.href, '_blank', 'noopener,noreferrer');
    onClose();
  }

  async function copy() {
    try {
      await navigator.clipboard.writeText(link.href);
      copied = true;
    } catch {
      error = 'The browser did not allow copying. Select the address and copy it.';
    }
  }
</script>

<Dialog title="Open this link?" {onClose}>
  <p class="lr-dialog__body">A host's output shows this link. Check where it really goes.</p>
  <p class="mono-small address">{escapeControls(link.href)}</p>
  {#if link.written !== link.href}
    <p class="small">The output wrote: <span class="mono-small address">{escapeControls(link.written)}</span></p>
  {/if}
  {#if link.refused}<p class="lr-field__error">{link.refused}</p>{/if}
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if copied}<p class="small" role="status">Copied.</p>{/if}
  <div class="lr-dialog__actions">
    <Button onclick={onClose}>Cancel</Button>
    <Button onclick={copy}>Copy</Button>
    <Button variant="primary" disabled={!!link.refused} onclick={open}>Open</Button>
  </div>
</Dialog>

<style>
  .address {
    overflow-wrap: anywhere;
    user-select: all;
  }
</style>
