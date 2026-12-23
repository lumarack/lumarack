<!--
  What an admin sees behind the Assistant button while nothing is set up
  (R0.13): what it is, what it needs, and the way to its settings.
-->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';

  let { onSettings, onClose }: { onSettings: () => void; onClose: () => void } = $props();
</script>

<Dialog title="The assistant is not set up" {onClose}>
  <p class="lr-dialog__body">
    It proposes commands, macros and runbooks and explains text you select in a terminal. It only writes text and never reaches your hosts.
  </p>
  <ol class="body">
    <li>Choose who answers: Claude, Gemini, another OpenAI-compatible service, or a model on your own computer such as Ollama.</li>
    <li>Enter the model and, except for a local one, an API key from that service. A chat subscription does not include an API key.</li>
    <li>Turn it on. Everyone who may connect to hosts then has this button, and sees what is sent before it is sent.</li>
  </ol>
  <div class="lr-dialog__actions">
    <Button onclick={onClose}>Close</Button>
    <Button variant="primary" onclick={onSettings}>Open its settings</Button>
  </div>
</Dialog>

<style>
  ol {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding-left: var(--space-6);
  }
</style>
