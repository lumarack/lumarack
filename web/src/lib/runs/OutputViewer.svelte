<!--
  One host's whole output (T9.3c): read once, shown as text only. No ANSI
  interpretation in v1.2: escape sequences and every other control,
  format or invisible character appear as escapes such as \x1b. The read
  is audited on the server (fleet.run.output).
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { fetchOutput, outputHref, type RunHost } from './api';
  import { escapeControls } from './text';
  import { bytesText } from './words';

  interface Props {
    workspace: string;
    run: string;
    host: RunHost;
    onClose: () => void;
  }

  let { workspace, run, host, onClose }: Props = $props();

  const api = getApi();
  let text = $state<string | null>(null);
  let error = $state('');

  async function load() {
    const res = await fetchOutput(api, workspace, run, host.hostId);
    if (res.ok) text = escapeControls(res.data);
    else error = errorText(res);
  }

  void load();
</script>

<Dialog title="Output of {host.hostName}" {onClose} wide>
  <p class="lr-dialog__body">
    <EnvironmentTag environment={host.environment} />
    {bytesText(host.outputBytes)}{host.outputTruncated ? ', cut at the 1 MiB limit' : ''}. Shown as plain text; control characters
    appear as escapes such as \x1b. Reading it is recorded in the audit log.
  </p>
  {#if error}
    <p class="lr-field__error" role="alert">{error}</p>
  {:else if text === null}
    <p class="small" role="status">Loading the output…</p>
  {:else}
    <!-- Focusable so the keyboard can scroll a long output. -->
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <pre class="mono-small output" tabindex="0" aria-label="Output of {host.hostName}">{text}</pre>
  {/if}
  <div class="lr-dialog__actions">
    <a class="lr-btn lr-btn--ghost" href={outputHref(workspace, run, host.hostId)} download="">Download</a>
    <Button onclick={onClose}>Close</Button>
  </div>
</Dialog>

<style>
  .output {
    margin: 0;
    max-height: 60vh;
    overflow: auto;
    padding: var(--space-3);
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-sm);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
</style>
