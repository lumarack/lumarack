<!--
  The user's keyword highlighting rules (T9.6): add, recolour, turn off and
  remove terms. Terms are plain text, never patterns; colours come from a
  fixed list of tokens. The list follows the user to every browser and the
  desktop app. Restoring the built-in rules deletes the saved list.
  Terms are user text, rendered only as input values.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { highlightColors, maxRules, maxTermChars, termProblem, type HighlightColor, type HighlightRule } from './highlight';
  import { rulesProblem, type HighlightRules } from './highlight-rules.svelte';

  interface Props {
    store: HighlightRules;
    onClose: () => void;
  }

  let { store, onClose }: Props = $props();

  const uid = $props.id();
  const colorNames: Record<HighlightColor, string> = {
    danger: 'Red (danger)',
    warning: 'Yellow (warning)',
    success: 'Green (success)',
    info: 'Blue (info)',
    accent: 'Amber (accent)',
  };

  let draft = $state<HighlightRule[]>([]);
  let busy = $state(false);
  let error = $state('');
  let loaded = $state(false);

  // The page may not have read the saved list yet; the form waits for it.
  void untrack(() => store.load()).then(() => {
    draft = store.rules.map((r) => ({ ...r }));
    loaded = true;
  });

  function add() {
    if (draft.length >= maxRules) return;
    draft.push({ term: '', color: 'danger', wholeWord: true, caseSensitive: false, enabled: true });
  }

  function remove(i: number) {
    draft.splice(i, 1);
  }

  async function save(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !loaded) return;
    const problem = rulesProblem(draft);
    if (problem) {
      error = problem;
      return;
    }
    busy = true;
    error = await store.save($state.snapshot(draft));
    busy = false;
    if (!error) onClose();
  }

  async function restore() {
    if (busy) return;
    busy = true;
    error = await store.reset();
    busy = false;
    if (!error) onClose();
  }
</script>

<Dialog title="Terminal highlighting" wide {onClose}>
  <form class="lr-dialog__form" onsubmit={save}>
    <p class="lr-dialog__body">
      Terms in terminal output are shown in their colour. A term is plain text, not a pattern. Only the colour changes; the output
      itself, copy and recordings stay as they are. Your list applies in every browser and the desktop app.
      {store.saved ? '' : 'The built-in list applies until you save your own.'}
    </p>
    {#if !loaded}
      <p class="small" role="status">Loading…</p>
    {:else if draft.length === 0}
      <p class="small muted">No rules: nothing is highlighted.</p>
    {:else}
      <ul class="rules" aria-label="Highlighting rules">
        {#each draft as rule, i (i)}
          {@const problem = rule.term === '' ? '' : termProblem(rule.term)}
          <li class="rule">
            <label class="check small">
              <input type="checkbox" bind:checked={rule.enabled} aria-label="Rule {i + 1} on" />
              On
            </label>
            <span class="term">
              <input
                id="{uid}-term-{i}"
                class="lr-input lr-input--mono"
                aria-label="Rule {i + 1} term"
                maxlength={maxTermChars * 2}
                spellcheck="false"
                autocomplete="off"
                bind:value={rule.term}
                aria-invalid={problem ? 'true' : undefined}
                aria-describedby={problem ? `${uid}-err-${i}` : undefined}
              />
              {#if problem}<span id="{uid}-err-{i}" class="lr-field__error small">{problem}</span>{/if}
            </span>
            <span class="swatch swatch--{rule.color}" aria-hidden="true"></span>
            <select class="lr-input" aria-label="Rule {i + 1} colour" bind:value={rule.color}>
              {#each highlightColors as c (c)}
                <option value={c}>{colorNames[c]}</option>
              {/each}
            </select>
            <label class="check small">
              <input type="checkbox" bind:checked={rule.wholeWord} />
              Whole word
            </label>
            <label class="check small">
              <input type="checkbox" bind:checked={rule.caseSensitive} />
              Match case
            </label>
            <Button variant="ghost" onclick={() => remove(i)} aria-label="Remove rule {i + 1}">Remove</Button>
          </li>
        {/each}
      </ul>
    {/if}
    <div>
      <Button onclick={add} disabled={!loaded || draft.length >= maxRules}>Add rule</Button>
      <span class="small muted">{draft.length} of {maxRules}</span>
    </div>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button variant="ghost" onclick={restore} disabled={busy || !loaded || !store.saved}>Restore built-in rules</Button>
      <Button onclick={onClose}>Cancel</Button>
      <Button variant="primary" type="submit" disabled={busy || !loaded}>Save</Button>
    </div>
  </form>
</Dialog>

<style>
  .rules {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    max-height: 50vh;
    overflow-y: auto;
  }
  .rule {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }
  .term {
    display: flex;
    flex-direction: column;
    flex: 1 1 12rem;
  }
  .check {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
  }
  .swatch {
    width: var(--space-3);
    height: var(--space-3);
    border-radius: var(--radius-sm);
    border: 1px solid var(--border-200);
  }
  .muted {
    color: var(--ink-200);
  }
  .swatch--danger {
    background: var(--terminal-red);
  }
  .swatch--warning {
    background: var(--terminal-yellow);
  }
  .swatch--success {
    background: var(--terminal-green);
  }
  .swatch--info {
    background: var(--terminal-blue);
  }
  .swatch--accent {
    background: var(--accent-text);
  }
</style>
