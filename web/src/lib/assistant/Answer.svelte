<!--
  A model's answer (R0.12, T147, T148): text nodes only, no HTML, markdown,
  links or images. Code blocks stand apart, say what looks risky in them, and
  offer to carry their text into an editor. Nothing here runs anything.
-->
<script lang="ts">
  import Copy from '@lucide/svelte/icons/copy';
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import Button from '../components/Button.svelte';
  import { carryProblem, draftProblem, parseAnswer, risksOf } from './answer';
  import Untrusted from './Untrusted.svelte';

  interface Props {
    text: string;
    /** Whether the answer has ended; nothing is carried on before. */
    finished: boolean;
    /** Each is absent where the user could not use that editor. */
    onRun?: (command: string) => void;
    onMacro?: (body: string) => void;
    /** Only for a whole runbook answer. */
    onRunbook?: () => void;
  }
  let { text, finished, onRun, onMacro, onRunbook }: Props = $props();

  const blocks = $derived(parseAnswer(text));
  const noDraft = $derived(draftProblem(blocks));
  let notice = $state('');

  async function copy(code: string, n: number) {
    try {
      await navigator.clipboard.writeText(code);
      notice = `Copied block ${n}.`;
    } catch {
      notice = 'The browser did not allow copying.';
    }
  }

  /** Each code block's number, counted from 1. */
  const numbers = $derived.by(() => {
    let n = 0;
    return blocks.map((b) => (b.kind === 'code' ? ++n : 0));
  });
</script>

<div class="answer" role="group" aria-label="Answer">
  {#if blocks.some((b) => b.kind === 'code')}
    <p class="small muted">
      The text is from a model and may be wrong. Risky commands are marked to help you read; the marking is not a safety check.
    </p>
  {/if}
  {#each blocks as b, i (i)}
    {#if b.kind === 'text'}
      <p class="body prose"><Untrusted text={b.text} /></p>
    {:else}
      {@const n = numbers[i]}
      {@const risks = risksOf(b.text)}
      {@const problem = carryProblem(b.text)}
      <div class="block" role="group" aria-label="Command block {n}">
        <pre class="mono-small"><code><Untrusted text={b.text} code /></code></pre>
        {#if risks.length > 0}
          <p class="risk small">
            <TriangleAlert size={16} aria-hidden="true" />
            <span><strong>Risky command:</strong> {risks.join('; ')}.</span>
          </p>
        {/if}
        {#if problem}
          <p class="small note">{problem}</p>
        {:else if !b.closed && finished}
          <p class="small note">The answer ended inside this block, so it cannot be copied or carried on.</p>
        {:else if finished && b.text.trim() !== ''}
          <div class="actions">
            <Button variant="ghost" onclick={() => copy(b.text, n)}>
              {#snippet icon()}<Copy />{/snippet}Copy<span class="lr-visually-hidden"> block {n}</span>
            </Button>
            {#if onRun}
              <Button variant="ghost" onclick={() => onRun(b.text)}>Open in Run command<span class="lr-visually-hidden">, block {n}</span></Button>
            {/if}
            {#if onMacro}
              <Button variant="ghost" onclick={() => onMacro(b.text)}>Save as macro<span class="lr-visually-hidden">, block {n}</span></Button>
            {/if}
          </div>
        {/if}
      </div>
    {/if}
  {/each}
  {#if onRunbook && finished}
    {#if noDraft}
      <p class="small note">No runbook draft: {noDraft}</p>
    {:else}
      <div class="actions"><Button onclick={onRunbook}>Start a runbook draft</Button></div>
    {/if}
  {/if}
  <p class="small muted" role="status">{notice}</p>
</div>

<style>
  .answer {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    min-width: 0;
  }

  p {
    margin: 0;
  }

  .prose {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .block {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-3);
    background: var(--bg-000);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
  }

  pre {
    margin: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    /* Shown in the order it would be read by a shell, never reordered. */
    direction: ltr;
    unicode-bidi: bidi-override;
  }

  .risk,
  .note {
    padding: var(--space-2);
    background: var(--bg-200);
    border-left: 4px solid var(--status-warn);
  }

  .risk {
    display: flex;
    gap: var(--space-2);
    align-items: flex-start;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .muted {
    color: var(--ink-200);
  }
</style>
