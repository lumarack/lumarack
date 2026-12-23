<!--
  One host's whole output (T9.3c): read once, shown as text only. No ANSI
  interpretation in v1.2: escape sequences and every other control,
  format or invisible character appear as escapes such as \x1b. The read
  is audited on the server (fleet.run.output).
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Download from '../save/Download.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { fetchOutput, fetchStepOutput, outputHref, stepOutputHref, type RunHost } from './api';
  import { escapeControls } from './text';
  import { bytesText } from './words';

  interface Props {
    workspace: string;
    run: string;
    host: RunHost;
    /** One step of a runbook run (T10.2c); without it, the host's whole output. */
    step?: { index: number; name: string; outputBytes: number; outputTruncated: boolean };
    onClose: () => void;
  }

  let { workspace, run, host, step, onClose }: Props = $props();

  const api = getApi();
  let text = $state<string | null>(null);
  let error = $state('');
  // Fixed for the dialog's life: the parent mounts it per host and step.
  // svelte-ignore state_referenced_locally
  const what = step ? `step ${step.index + 1} of ${host.hostName}` : host.hostName;
  // svelte-ignore state_referenced_locally
  const info = step ?? host;
  // svelte-ignore state_referenced_locally
  const href = step ? stepOutputHref(workspace, run, host.hostId, step.index) : outputHref(workspace, run, host.hostId);

  async function load() {
    const res = step ? await fetchStepOutput(api, workspace, run, host.hostId, step.index) : await fetchOutput(api, workspace, run, host.hostId);
    if (res.ok) text = escapeControls(res.data);
    else if (res.status === 409) error = 'The host is still running. Its steps\' output can be read when it finishes.';
    else error = errorText(res);
  }

  void load();
</script>

<Dialog title="Output of {what}" {onClose} wide>
  <p class="lr-dialog__body">
    <EnvironmentTag environment={host.environment} />
    {bytesText(info.outputBytes)}{info.outputTruncated ? ', cut at the 1 MiB limit' : ''}. Shown as plain text; control characters
    appear as escapes such as \x1b. Reading it is recorded in the audit log.
  </p>
  {#if error}
    <p class="lr-field__error" role="alert">{error}</p>
  {:else if text === null}
    <p class="small" role="status">Loading the output…</p>
  {:else}
    <!-- Focusable so the keyboard can scroll a long output. -->
    <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
    <pre class="mono-small output" tabindex="0" aria-label="Output of {what}">{text}</pre>
  {/if}
  <div class="lr-dialog__actions">
    <Download from={href} name="run-{run}-{host.hostId}{step ? `-step-${step.index}` : ''}.txt">Download</Download>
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
