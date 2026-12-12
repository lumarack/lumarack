<!--
  Sends a macro (T9.5b): its parameters, the final text exactly as it will
  leave, and the target. Values are inserted literally, without shell
  quoting; each is one line without control characters. A shared macro
  changed since the user last sent it shows who changed it, when, and the
  diff, and needs a click before any target (Decision 5). Several lines go
  into a pane as one paste only while the remote has bracketed paste on;
  otherwise every line runs, so they are listed and confirmed. MultiExec
  gets them one line at a time through its line route; Run Command opens
  its preview with the text filled in. Everything is shown as text.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { errorText } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { escapeControls } from '../runs/text';
  import { diffLines, expand, linesOf, valueProblem, type Macro, type Revision } from './macro';
  import type { MacroStore } from './store.svelte';
  import type { SendTargets } from './targets';

  interface Props {
    store: MacroStore;
    macro: Macro;
    targets: SendTargets;
    onClose: () => void;
  }

  let { store, macro: m, targets, onClose }: Props = $props();

  const uid = $props.id();
  type Target = 'pane' | 'group' | 'run';
  const available = $derived(
    (['pane', 'group', 'run'] as Target[]).filter((t) => (t === 'pane' ? !!targets.pane : t === 'group' ? !!targets.group : !!targets.run)),
  );
  let target = $state<Target>(untrack(() => (targets.pane ? 'pane' : targets.group ? 'group' : 'run')));

  let values = $state<Record<string, string>>(
    untrack(() => Object.fromEntries(m.params.map((p) => [p.name, p.default !== '' ? p.default : (p.choices[0] ?? '')]))),
  );
  const problems = $derived(Object.fromEntries(m.params.map((p) => [p.name, valueProblem(values[p.name] ?? '')])));
  const valuesOk = $derived(Object.values(problems).every((p) => p === ''));
  const finalText = $derived(expand(m.body, values));
  const lines = $derived(linesOf(finalText));
  const multi = $derived(lines.length > 1);

  // The change flag (Decision 5).
  const review = untrack(() => store.needsReview(m));
  const lastSent = untrack(() => store.lastSent(m));
  let reviewed = $state(false);
  let revisions = $state<Revision[] | null>(null);
  let revisionsError = $state('');
  $effect(() => {
    if (!review || lastSent === null) return;
    void store.revisions(m).then((r) => {
      if (typeof r === 'string') revisionsError = r;
      else revisions = r;
    });
  });
  const before = $derived(revisions?.find((r) => r.revision === lastSent) ?? null);
  const ready = $derived(valuesOk && (!review || reviewed));

  let linesConfirmed = $state(false);
  let busy = $state(false);
  let error = $state('');
  let status = $state('');
  /** MultiExec: the line the server asked a destructive confirmation for, and the lines from it on. */
  let destructiveFrom = $state<number | null>(null);

  const pane = $derived(targets.pane);
  /** Read when the dialog opens, and again by the pane at insert time. */
  let bracketed = $state(untrack(() => targets.pane?.bracketedPaste() ?? false));
  const ref = $derived({ id: m.id, revision: m.revision });
  const when = (iso: string) => {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? 'an unknown date' : d.toLocaleString();
  };
  const groupLines = $derived(lines.filter((l) => l !== ''));

  function done(message: string) {
    void store.markSent(m);
    status = message;
    onClose();
  }

  function toPane(run: boolean) {
    error = '';
    if (!ready || !pane) return;
    if (pane.live) {
      error = 'This pane is in a live broadcast. Send to the group instead.';
      return;
    }
    if (multi && !bracketed && !linesConfirmed) return;
    const res = pane.insert(finalText, run, multi && !bracketed && linesConfirmed);
    if (res === 'not_bracketed') {
      // Bracketed paste went off since the dialog opened: list the lines and ask.
      bracketed = false;
      linesConfirmed = false;
      error = 'The shell on this host turned bracketed paste off: each line would run at once. Read the lines and confirm.';
      return;
    }
    if (res === 'closed') {
      error = 'The terminal is not connected.';
      return;
    }
    done('Sent.');
  }

  async function toGroup(from = 0, confirmFirst = false) {
    error = '';
    const g = targets.group;
    if (!ready || !g || busy) return;
    busy = true;
    destructiveFrom = null;
    for (let i = from; i < groupLines.length; i++) {
      const res = await g.send(groupLines[i], ref, confirmFirst && i === from);
      if (!res.ok) {
        busy = false;
        if (res.code === 'confirm_destructive') destructiveFrom = i;
        else if (res.code === 'macro_changed') {
          error = 'The macro was changed since you opened it. Close this and open it again to see the change.';
          void store.load();
        } else error = `${errorText(res)}${i > 0 ? ` Lines 1 to ${i} were sent.` : ''}`;
        return;
      }
    }
    busy = false;
    done('Sent to the group.');
  }

  function toRun() {
    if (!ready || !targets.run) return;
    void store.markSent(m);
    targets.run(finalText, ref);
    onClose();
  }

  const targetNames: Record<Target, string> = { pane: 'This pane', group: 'Broadcast group', run: 'Run command' };
</script>

<Dialog title="Send macro {m.name}" wide {onClose}>
  {#if review}
    <section class="flag" aria-labelledby="{uid}-flag">
      <h3 id="{uid}-flag" class="body strong">
        {lastSent === null ? 'You have not sent this shared macro before.' : 'This shared macro changed since you last sent it.'}
      </h3>
      <p class="small">
        Revision {m.revision}, changed by {m.updatedByName || 'a deleted user'} on {when(m.updatedAt)}. Read it before you send it.
      </p>
      {#if lastSent !== null}
        {#if revisionsError}
          <p class="lr-field__error" role="alert">{revisionsError}</p>
        {:else if revisions && !before}
          <p class="small">Revision {lastSent}, the one you last sent, is no longer kept. Read the whole text below.</p>
        {:else if before}
          <pre class="mono-small diff" aria-label="Changes since revision {lastSent}">{#each diffLines(before.body, m.body) as d, i (i)}<span
                class="d-{d.kind}">{d.kind === 'add' ? '+ ' : d.kind === 'del' ? '- ' : '  '}{escapeControls(d.text)}
</span>{/each}</pre>
        {:else}
          <p class="small muted" role="status">Loading the change…</p>
        {/if}
      {/if}
      <label class="check small"><input type="checkbox" bind:checked={reviewed} /> I have read this macro as it is now.</label>
    </section>
  {/if}

  {#if m.params.length > 0}
    <fieldset class="params">
      <legend class="label">Parameters</legend>
      <p class="small muted">Values are inserted exactly as typed, without shell quoting. Each is one line.</p>
      {#each m.params as p (p.name)}
        <div class="lr-field">
          <label class="lr-field__label mono-small" for="{uid}-{p.name}">{p.name}</label>
          {#if p.choices.length > 0}
            <select id="{uid}-{p.name}" class="lr-input" bind:value={values[p.name]}>
              {#each p.choices as c (c)}<option value={c}>{c}</option>{/each}
            </select>
          {:else}
            <input
              id="{uid}-{p.name}"
              class="lr-input lr-input--mono"
              bind:value={values[p.name]}
              aria-invalid={problems[p.name] ? 'true' : undefined}
              aria-describedby={problems[p.name] ? `${uid}-${p.name}-error` : p.description ? `${uid}-${p.name}-help` : undefined}
            />
          {/if}
          {#if problems[p.name]}
            <p id="{uid}-{p.name}-error" class="lr-field__error">{problems[p.name]}</p>
          {:else if p.description}
            <p id="{uid}-{p.name}-help" class="lr-field__help">{p.description}</p>
          {/if}
        </div>
      {/each}
    </fieldset>
  {/if}

  <h3 class="label" id="{uid}-final">Final text{multi ? ` (${lines.length} lines)` : ''}</h3>
  <pre class="mono-small final" aria-labelledby="{uid}-final">{escapeControls(finalText)}</pre>

  {#if available.length === 0}
    <p class="small" role="status">Open a terminal in this workspace, start a broadcast, or get the run-commands grant to send a macro.</p>
  {:else}
    <fieldset class="targets">
      <legend class="label">Send to</legend>
      {#each available as t (t)}
        <label class="check small"><input type="radio" name="{uid}-target" value={t} bind:group={target} /> {targetNames[t]}</label>
      {/each}
    </fieldset>

    {#if target === 'pane' && pane}
      <p class="small">
        The focused terminal on {pane.hostName} <EnvironmentTag environment={pane.environment} />.
        {#if multi && bracketed}Insert pastes the lines as one block; nothing runs before Enter.{/if}
      </p>
      {#if pane.live}
        <p class="lr-field__error" role="alert">This pane is in a live broadcast, which would mirror the text. Send to the group instead.</p>
      {:else if multi && !bracketed}
        <p class="small">
          The shell on this host does not hold a paste for Enter (bracketed paste is off), so each line runs as soon as it arrives.
        </p>
        <ol class="mono-small lines">
          {#each lines as l, i (i)}<li>{escapeControls(l)}</li>{/each}
        </ol>
        <label class="check small"><input type="checkbox" bind:checked={linesConfirmed} /> Run these {lines.length} lines one after another.</label>
      {/if}
      <div class="lr-dialog__actions">
        <Button onclick={onClose}>Cancel</Button>
        {#if !multi || bracketed}
          <Button disabled={!ready || pane.live} onclick={() => toPane(false)}>Insert</Button>
          <Button variant="primary" disabled={!ready || pane.live} onclick={() => toPane(true)}>Run</Button>
        {:else}
          <Button variant="primary" disabled={!ready || pane.live || !linesConfirmed} onclick={() => toPane(true)}>Run {lines.length} lines</Button>
        {/if}
      </div>
    {:else if target === 'group' && targets.group}
      {@const g = targets.group}
      <p class="small">
        Sends {groupLines.length === 1 ? 'the line' : `these ${groupLines.length} lines, one at a time,`} to the {g.joined} terminal{g.joined === 1 ? '' : 's'} of the
        broadcast group{#if g.hasProd}, prod among them <EnvironmentTag environment="prod" />{/if}. Each line runs at once and is audited with this macro.
      </p>
      {#if multi}
        <ol class="mono-small lines">
          {#each groupLines as l, i (i)}<li>{escapeControls(l)}</li>{/each}
        </ol>
      {/if}
      {#if destructiveFrom !== null}
        {@const k = destructiveFrom}
        <p class="lr-field__error" role="alert">
          Line {k + 1} matches a destructive pattern. {k > 0 ? `Lines 1 to ${k} were sent. ` : ''}Send it and the rest?
        </p>
      {/if}
      <div class="lr-dialog__actions">
        <Button onclick={onClose}>Cancel</Button>
        {#if destructiveFrom !== null}
          {@const k = destructiveFrom}
          <Button variant="danger" disabled={busy} onclick={() => toGroup(k, true)}>Send line {k + 1} and the rest</Button>
        {:else}
          <Button variant="primary" disabled={!ready || busy || groupLines.length === 0} onclick={() => toGroup()}>
            {busy ? 'Sending…' : `Send to ${g.joined} terminal${g.joined === 1 ? '' : 's'}`}
          </Button>
        {/if}
      </div>
    {:else if target === 'run' && targets.run}
      <p class="small">
        Opens Run command with this text, where you choose the hosts and see them before anything runs.
        {#if targets.openTerminals > 0}
          Run command is another page: the {targets.openTerminals} terminal{targets.openTerminals === 1 ? '' : 's'} open here will close.
        {/if}
      </p>
      <div class="lr-dialog__actions">
        <Button onclick={onClose}>Cancel</Button>
        <Button variant="primary" disabled={!ready} onclick={toRun}>Open in Run command</Button>
      </div>
    {/if}
  {/if}
  {#if !valuesOk}<p class="lr-field__error" role="alert">Fix the values above first.</p>{/if}
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if status}<p class="small" role="status">{status}</p>{/if}
</Dialog>

<style>
  .flag {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-3);
    margin-bottom: var(--space-3);
    border: 1px solid var(--border-200);
    border-left: 3px solid var(--accent);
    border-radius: var(--radius-md);
    background: var(--bg-200);
  }

  .params,
  .targets {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0 0 var(--space-3);
    padding: 0;
    border: none;
  }

  .targets {
    flex-direction: row;
    flex-wrap: wrap;
    gap: var(--space-4);
  }

  .final,
  .diff,
  .lines {
    margin: 0 0 var(--space-3);
    padding: var(--space-2) var(--space-3);
    max-height: 16rem;
    overflow: auto;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    background: var(--bg-000);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-md);
  }

  .lines {
    padding-left: var(--space-6);
  }

  .d-add {
    font-weight: 600;
  }

  .d-del {
    color: var(--ink-200);
    text-decoration: line-through;
  }

  .check {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .muted {
    color: var(--ink-200);
  }
</style>
