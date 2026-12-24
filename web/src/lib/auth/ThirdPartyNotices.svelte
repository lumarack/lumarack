<!--
  The licences of the software Lumarack includes, for About and for Settings.
  Shown in a dialog: following the link would leave the page and end the
  open terminals, and the desktop window opens no new tabs. A modified click
  still follows it.
-->
<script lang="ts">
  import Dialog from '../components/Dialog.svelte';

  const path = '/third-party-notices.txt';

  /** The notices while their dialog is open. */
  let notices = $state<string | null>(null);

  async function show(e: MouseEvent) {
    if (e.ctrlKey || e.metaKey || e.shiftKey) return;
    e.preventDefault();
    notices = 'Loading…';
    let text = 'The notices could not be read.';
    try {
      const res = await fetch(path, { credentials: 'same-origin', redirect: 'error' });
      if (res.ok) text = await res.text();
    } catch {
      // The message above says so.
    }
    if (notices !== null) notices = text;
  }
</script>

<a href={path} target="_blank" rel="noopener" onclick={show}>Third-party notices</a>

{#if notices !== null}
  <Dialog title="Third-party notices" wide onClose={() => (notices = null)}>
    <pre class="notices mono-small">{notices}</pre>
  </Dialog>
{/if}

<style>
  a {
    color: var(--accent-text);
  }

  .notices {
    margin: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
</style>
