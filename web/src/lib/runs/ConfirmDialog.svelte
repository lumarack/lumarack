<!--
  Confirms a run (T9.3 Decision 3). With a prod target the user types
  "prod"; a command that matches a destructive pattern needs a second,
  separate step. The server checks both again: a run without them is
  refused (428), so this dialog is a guard for people, not the boundary.
-->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import type { Preview } from './api';
  import { destructiveLines, escapeControls, hiddenChars } from './text';

  interface Props {
    preview: Preview;
    command: string;
    /** Starts the run; answers an error to show, or null once it started. */
    send: (confirmEnvironment: string, confirmDestructive: boolean) => Promise<string | null>;
    onClose: () => void;
  }

  let { preview, command, send, onClose }: Props = $props();

  // svelte-ignore state_referenced_locally
  let step = $state<'prod' | 'destructive' | 'run'>(preview.prod ? 'prod' : preview.destructive ? 'destructive' : 'run');
  let typed = $state('');
  let pending = $state(false);
  let error = $state('');

  const prodHosts = $derived(preview.hosts.filter((h) => h.environment === 'prod'));
  const lines = $derived(destructiveLines(command));
  const count = $derived(preview.hosts.length);
  const hidden = $derived(hiddenChars(command));
  const hostsWord = $derived(count === 1 ? '1 host' : `${count} hosts`);

  function close() {
    if (!pending) onClose();
  }

  async function go(event: SubmitEvent) {
    event.preventDefault();
    if (pending) return;
    if (step === 'prod') {
      // Exact: "Prod" or " prod" does not confirm, as on the server.
      if (typed !== 'prod') return;
      if (preview.destructive) {
        step = 'destructive';
        return;
      }
    }
    pending = true;
    error = '';
    const err = await send(preview.prod ? typed : '', preview.destructive);
    pending = false;
    if (err) error = err;
  }
</script>

<Dialog title={step === 'destructive' ? 'This command may destroy data' : `Run on ${hostsWord}?`} onClose={close} wide>
  <form class="lr-dialog__form" onsubmit={go}>
    <pre class="mono-small command" aria-label="Command to run">{escapeControls(command)}</pre>
    {#if hidden.length > 0}
      <p class="lr-field__error">The command holds hidden or control characters, shown above as escapes: {hidden.join(' ')}.</p>
    {/if}
    {#if step === 'prod'}
      <p class="lr-dialog__body">
        {prodHosts.length === 1 ? '1 target is' : `${prodHosts.length} targets are`} in <EnvironmentTag environment="prod" />. The command runs on
        all {hostsWord} at once, {preview.concurrency} at a time.
      </p>
      <ul class="lr-dialog__list hosts" aria-label="Prod targets">
        {#each prodHosts as h (h.hostId)}<li class="mono-small">{h.hostName}</li>{/each}
      </ul>
      <Input label="Type prod to confirm" help="Type prod exactly." mono autocomplete="off" spellcheck={false} bind:value={typed} />
    {:else if step === 'destructive'}
      <p class="lr-dialog__body">
        The command matches a pattern that can destroy data or stop hosts. The patterns are a guard, not a boundary: a harmful command
        can match none of them.
      </p>
      <ol class="lr-dialog__list" aria-label="Matching lines">
        {#each lines as l (l.line)}
          <li class="mono-small">
            <span class="num">{l.line}</span>
            {#each l.segments as s, i (i)}{#if s.hit}<mark>{s.text}</mark>{:else}{s.text}{/if}{/each}
          </li>
        {/each}
      </ol>
      <p class="lr-dialog__body">It runs on {hostsWord}{preview.prod ? ', prod included' : ''}.</p>
    {:else}
      <p class="lr-dialog__body">The command runs on {hostsWord}, {preview.concurrency} at a time, each for at most {preview.timeoutSeconds} s.</p>
    {/if}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={close} disabled={pending}>Cancel</Button>
      {#if step === 'prod'}
        <Button type="submit" variant="danger" disabled={pending || typed !== 'prod'}>{preview.destructive ? 'Continue' : `Run on ${hostsWord}`}</Button>
      {:else if step === 'destructive'}
        <Button type="submit" variant="danger" disabled={pending}>Run the destructive command</Button>
      {:else}
        <Button type="submit" variant="primary" disabled={pending}>Run on {hostsWord}</Button>
      {/if}
    </div>
  </form>
</Dialog>

<style>
  .command {
    margin: 0;
    padding: var(--space-3);
    max-height: 12rem;
    overflow: auto;
    background: var(--bg-100);
    border-radius: var(--radius-sm);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .hosts {
    max-height: 12rem;
    overflow: auto;
  }

  .num {
    color: var(--ink-200);
    margin-right: var(--space-2);
  }

  mark {
    background: var(--status-crit);
    color: var(--on-status);
  }

  li {
    overflow-wrap: anywhere;
    white-space: pre-wrap;
  }
</style>
