<!--
  A one-time password, shown once: copy it, then close. It stays in the
  caller's memory only until onClose, and is never stored or logged.
-->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';

  let { username, password, onClose }: { username: string; password: string; onClose: () => void } = $props();

  let note = $state('');

  async function copy() {
    try {
      await navigator.clipboard.writeText(password);
      note = 'Copied. The clipboard is not cleared later.';
    } catch {
      note = 'Copying is not available here. Select the password instead.';
    }
  }
</script>

<Dialog title="One-time password for {username}" {onClose}>
  <p class="lr-dialog__body">
    Give it to {username} now. It is shown only this once, and they must choose their own password when they sign in.
  </p>
  <p class="lr-dialog__body"><code class="mono-small">{password}</code></p>
  {#if note}<p class="small" role="status">{note}</p>{/if}
  <div class="lr-dialog__actions">
    <Button onclick={copy}>Copy password</Button>
    <Button variant="primary" onclick={onClose}>Done</Button>
  </div>
</Dialog>
