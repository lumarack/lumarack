<!--
  The command editor (T9.3c): monospace, with its line count and size, the
  warning that command lines are stored and audited, and the lines that
  match a destructive pattern highlighted below it.
-->
<script lang="ts">
  import { maxCommandBytes } from './api';
  import { byteLength, destructiveLines, hiddenChars, lineCount } from './text';

  interface Props {
    value: string;
    disabled?: boolean;
  }

  let { value = $bindable(''), disabled = false }: Props = $props();

  const uid = $props.id();
  const bytes = $derived(byteLength(value));
  const lines = $derived(lineCount(value));
  const hits = $derived(destructiveLines(value));
  const tooLong = $derived(bytes > maxCommandBytes);
  const hidden = $derived(hiddenChars(value));
</script>

<div class="lr-field editor">
  <label class="lr-field__label" for="{uid}-command">Command</label>
  <textarea
    id="{uid}-command"
    class="lr-input lr-input--mono command"
    rows="6"
    spellcheck="false"
    autocomplete="off"
    autocapitalize="off"
    {disabled}
    aria-describedby="{uid}-warn {uid}-count"
    aria-invalid={tooLong ? 'true' : undefined}
    bind:value
  ></textarea>
  <p id="{uid}-count" class="lr-field__help" class:lr-field__error={tooLong}>
    {lines} {lines === 1 ? 'line' : 'lines'}, {bytes.toLocaleString('en')} of {maxCommandBytes.toLocaleString('en')} bytes. All lines
    run as one shell input on each host.
  </p>
  <p id="{uid}-warn" class="lr-field__help">
    The command text is stored with the run and its start is written to the audit log: never put passwords or other secrets in it.
    Commands run without a terminal, so a password prompt waits until the timeout; use <code>sudo -n</code>.
  </p>
  {#if hidden.length > 0}
    <p class="lr-field__error" role="alert">
      The command holds hidden or control characters that may make it run differently from how it looks: {hidden.join(' ')}. Remove
      them unless you mean them.
    </p>
  {/if}
  {#if hits.length > 0}
    <div class="hits" role="note" aria-label="Destructive patterns">
      <p class="small">
        {hits.length === 1 ? 'This line matches' : 'These lines match'} a destructive pattern; the run will need a second confirmation.
      </p>
      <ol class="mono-small">
        {#each hits as l (l.line)}
          <li><span class="num">{l.line}</span>{#each l.segments as s, i (i)}{#if s.hit}<mark>{s.text}</mark>{:else}{s.text}{/if}{/each}</li>
        {/each}
      </ol>
    </div>
  {/if}
</div>

<style>
  .editor {
    align-self: stretch;
  }

  .command {
    width: 100%;
    max-width: 60rem;
    box-sizing: border-box;
    resize: vertical;
    white-space: pre;
  }

  .editor p {
    margin: 0;
  }

  .hits {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding: var(--space-3);
    border: 1px solid var(--status-crit);
    border-radius: var(--radius-sm);
    max-width: 60rem;
  }

  .hits ol {
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .hits li {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .num {
    color: var(--ink-200);
    margin-right: var(--space-2);
  }

  mark {
    background: var(--status-crit);
    color: var(--on-status);
  }
</style>
