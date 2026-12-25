<!--
  Runs one runbook (T10.2c): parameters, targets, the dry run (the hosts,
  the batches in order and every step's final text, escaped), the typed prod
  and destructive confirmations, and the run's results by host. Nothing runs
  without the preview and the server-checked confirmations; the server runs
  exactly the previewed revision, parameters and hosts or answers 409.
-->
<script lang="ts">
  import { onDestroy } from 'svelte';
  import { errorText, getApi, type ApiError } from '../api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import { cancelRun, concurrencyRange, defaultConcurrency, type Targets } from '../runs/api';
  import ConfirmDialog from '../runs/ConfirmDialog.svelte';
  import { RunPoll } from '../runs/poll.svelte';
  import TargetPicker from '../runs/TargetPicker.svelte';
  import { escapeControls, hiddenChars } from '../runs/text';
  import { duration, hostStatusText, reasonText, resultBadge, resultOf, runStatusText } from '../runs/words';
  import { relativeTime } from '../time';
  import type { Again } from '../macros/handoff';
  import ScheduleDialog from '../schedules/ScheduleDialog.svelte';
  import RunbookResults from './RunbookResults.svelte';
  import { asRunPreview, previewRunbook, startRunbook, type Runbook, type RunbookPreview } from './api';

  interface Props {
    workspace: string;
    runbook: Runbook;
    /** Called when a run starts, with the runbook revision it ran. */
    onStarted?: (revision: number, manifest: string) => void;
    /** Whether the user is a workspace admin, who may allow hosts for schedules. */
    admin?: boolean;
    /** A stopped schedule of this runbook, to be previewed and confirmed again (R0.17). */
    again?: Again | null;
  }

  let { workspace, runbook, onStarted, admin = false, again = null }: Props = $props();
  // svelte-ignore state_referenced_locally
  const before = again;

  const api = getApi();
  const uid = $props.id();

  // The parent keys this component by runbook and revision, so the parameters are fixed here.
  // svelte-ignore state_referenced_locally
  let values = $state<Record<string, string>>(Object.fromEntries(runbook.spec.params.map((p) => [p.name, before?.params[p.name] ?? ''])));
  let custom = $state(!!before);
  let scheduling = $state<{ preview: RunbookPreview; command: string } | null>(null);
  /** The schedule being confirmed again; gone once it is saved. */
  let replacing = $state(before?.schedule ?? null);
  let scheduled = $state('');
  let targets = $state<Targets | null>(null);
  let concurrency = $state(defaultConcurrency);
  let preview = $state<RunbookPreview | null>(null);
  let previewKey = '';
  let previewing = $state(false);
  let error = $state('');
  let confirming = $state(false);
  let poll = $state<RunPoll | null>(null);
  let cancelling = $state(false);

  const inputKey = $derived(JSON.stringify([runbook.id, runbook.revision, values, custom ? targets : null, custom, concurrency]));
  const optionsOk = $derived(Number.isInteger(concurrency) && concurrency >= concurrencyRange[0] && concurrency <= concurrencyRange[1]);
  const ready = $derived(optionsOk && (!custom || targets !== null) && runbook.spec.params.every((p) => (values[p.name] ?? '') !== ''));
  const detail = $derived(poll?.detail ?? null);

  // A preview belongs to what it was made for: editing anything drops it.
  $effect(() => {
    if (preview && inputKey !== previewKey) preview = null;
  });

  onDestroy(() => poll?.stop());

  const names = $derived(new Map(preview ? [...preview.hosts, ...preview.skipped].map((h) => [h.hostId, h.hostName]) : []));
  /** What the confirmation dialog shows as the command: every step, final text. */
  const confirmText = $derived(
    preview?.steps.map((s) => (s.kind === 'run' ? s.command : `copy ${s.file} to ${s.dest} (mode ${s.mode})`)).join('\n') ?? '',
  );

  async function makePreview() {
    if (!ready || previewing) return;
    const key = inputKey;
    previewing = true;
    error = '';
    scheduled = '';
    preview = null;
    const res = await previewRunbook(api, workspace, runbook.id, {
      revision: runbook.revision,
      params: { ...values },
      targets: custom ? targets : null,
      concurrency,
    });
    previewing = false;
    if (!res.ok) {
      error = previewError(res);
      return;
    }
    previewKey = key;
    preview = res.data;
  }

  function previewError(res: ApiError): string {
    switch (res.code) {
      case 'runbook_changed':
        return 'The runbook changed since you opened it. Reload it to see the new revision.';
      case 'files_missing':
        return 'The runbook copies files that are not attached. An admin must attach them first.';
      case 'invalid_params':
        return 'A parameter value is missing, unknown or not valid. Check the values.';
      case 'no_runnable_hosts':
        return 'None of these hosts can run the runbook.';
      default:
        return errorText(res);
    }
  }

  function startError(res: ApiError): string {
    switch (res.code) {
      case 'preview_gone':
        return 'The preview expired or was already used. Preview again.';
      case 'targets_changed':
        return 'The hosts changed since the preview. Preview again to see the new list.';
      case 'runbook_changed':
        return 'The runbook changed since the preview. Reload it and preview again.';
      default:
        return `${errorText(res)} Preview again to retry.`;
    }
  }

  /** Starts the previewed run; the preview is used up by this attempt, refused or not. */
  async function send(confirmEnvironment: string, confirmDestructive: boolean): Promise<string | null> {
    if (!preview) return 'Preview again.';
    const p = preview;
    const res = await startRunbook(api, workspace, p.previewId, confirmEnvironment, confirmDestructive);
    confirming = false;
    preview = null;
    if (!res.ok) {
      error = startError(res);
      return error;
    }
    poll?.stop();
    poll = new RunPoll(api, workspace, res.data);
    poll.start();
    onStarted?.(p.revision, p.manifestSha256);
    return null;
  }

  async function cancel() {
    if (!poll || cancelling) return;
    const p = poll;
    cancelling = true;
    const res = await cancelRun(api, workspace, p.id);
    if (poll !== p) return;
    cancelling = false;
    if (!res.ok) p.error = errorText(res);
    await p.refresh(true);
  }
</script>

<section class="run" aria-labelledby="{uid}-h">
  <h3 id="{uid}-h" class="heading-2">Run this runbook</h3>
  {#if replacing}
    <p class="small" role="status">
      This is what the schedule {replacing.name} ran. Check the values and hosts, preview, and choose “Schedule…” to confirm it again.
      <Button variant="ghost" onclick={() => (replacing = null)}>Make it a new schedule instead</Button>
    </p>
  {/if}
  {#each runbook.spec.params as p (p.name)}
    <Input label={p.name} help={p.pattern ? `Must match ${p.pattern}` : 'One printable line.'} mono autocomplete="off" spellcheck={false} bind:value={values[p.name]} />
  {/each}
  <fieldset class="lr-field targets">
    <legend class="lr-field__label">Targets</legend>
    <label><input type="radio" name="{uid}-t" checked={!custom} onchange={() => (custom = false)} /> The runbook's own targets{runbook.spec.targets ? '' : ' (none set: choose targets)'}</label>
    <label><input type="radio" name="{uid}-t" checked={custom} onchange={() => (custom = true)} /> Choose targets</label>
  </fieldset>
  {#if custom}<TargetPicker {workspace} initial={{ mode: 'hosts', hostIds: before?.hostIds }} bind:value={targets} />{/if}
  <div class="lr-field">
    <label class="lr-field__label" for="{uid}-c">Hosts at a time (at most the batch size, {runbook.spec.strategy.batchSize})</label>
    <input id="{uid}-c" class="lr-input" type="number" min={concurrencyRange[0]} max={concurrencyRange[1]} step="1" bind:value={concurrency} />
  </div>
  <Button variant="primary" disabled={!ready || previewing || (!custom && !runbook.spec.targets)} onclick={makePreview}>
    {previewing ? 'Resolving hosts…' : 'Preview (dry run)'}
  </Button>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if scheduled}
    <p class="small" role="status">
      The schedule was saved. <a href="/schedules?{new URLSearchParams({ w: workspace, schedule: scheduled })}">Open it</a>
    </p>
  {/if}

  {#if preview}
    {@const p = preview}
    {@const hidden = hiddenChars(confirmText)}
    <section class="preview" aria-labelledby="{uid}-p">
      <h4 id="{uid}-p" class="body strong">
        Dry run: {p.hosts.length} {p.hosts.length === 1 ? 'host' : 'hosts'} in {p.batches.length} {p.batches.length === 1 ? 'batch' : 'batches'}, {p.steps.length}
        {p.steps.length === 1 ? 'step' : 'steps'}{p.skipped.length ? `; ${p.skipped.length} cannot run` : ''}
      </h4>
      <p class="small muted">
        Nothing has reached a host. Batches of {p.strategy.batchSize}, {p.concurrency} at a time; the run stops when more than
        {p.strategy.maxFailPercent}% of the hosts finished so far failed, and a host's first failing step ends that host. Valid until
        {new Date(p.expiresAt).toLocaleTimeString()}, for one run attempt.
      </p>
      {#if p.prod}<p class="small"><EnvironmentTag environment="prod" /> Prod hosts are in the list; the run needs you to type prod.</p>{/if}
      {#if p.destructive}<p class="small"><Badge status="crit" label="Destructive" /> A step matches a destructive pattern; the run needs a second confirmation.</p>{/if}
      {#if hidden.length > 0}
        <p class="lr-field__error" role="alert">A step holds hidden or control characters, shown below as escapes: {hidden.join(' ')}.</p>
      {/if}
      <h5 class="label">Steps, as each host receives them</h5>
      <ol class="steps">
        {#each p.steps as s (s.index)}
          <li>
            <span class="strong">{s.index + 1}. {escapeControls(s.name)}</span>
            {#if s.sudo}<Badge status="warn" label="sudo" />{/if}
            {#if s.destructive}<Badge status="crit" label="Destructive" />{/if}
            <span class="small muted">timeout {s.timeoutSeconds} s</span>
            {#if s.kind === 'run'}
              <pre class="mono-small command" aria-label="Final text of step {s.index + 1}">{escapeControls(s.command)}</pre>
            {:else}
              <pre class="mono-small command" aria-label="Copy of step {s.index + 1}">{escapeControls(`copy ${s.file} (${s.fileSize} bytes, sha256 ${s.fileSha256}) to ${s.dest}, mode ${s.mode}`)}</pre>
            {/if}
          </li>
        {/each}
      </ol>
      <h5 class="label">Batches, in order</h5>
      <ol class="batches">
        {#each p.batches as b, i (i)}
          <li><span class="strong">Batch {i + 1}:</span> <span class="mono-small">{b.map((id) => escapeControls(names.get(id) ?? id)).join(', ')}</span></li>
        {/each}
      </ol>
      <table class="lr-hosttable">
        <thead><tr><th scope="col">Host</th><th scope="col">Environment</th><th scope="col">SSH endpoint</th></tr></thead>
        <tbody>
          {#each p.hosts as h (h.hostId)}
            <tr class:prod={h.environment === 'prod'}>
              <td class="mono-small">{h.hostName}</td>
              <td><EnvironmentTag environment={h.environment} /></td>
              <td class="mono-small">{h.address}{h.port ? `:${h.port}` : ''}</td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if p.skipped.length > 0}
        <h5 class="label">Cannot run</h5>
        <table class="lr-hosttable">
          <thead><tr><th scope="col">Host</th><th scope="col">Environment</th><th scope="col">Reason</th></tr></thead>
          <tbody>
            {#each p.skipped as h (h.hostId)}
              <tr>
                <td class="mono-small">{h.hostName || h.hostId}</td>
                <td><EnvironmentTag environment={h.environment} /></td>
                <td class="small">{reasonText(h.reason)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
      <div class="actions">
        <Button variant={p.prod || p.destructive ? 'danger' : 'primary'} onclick={() => (confirming = true)}>
          Run on {p.hosts.length} {p.hosts.length === 1 ? 'host' : 'hosts'}…
        </Button>
        <Button onclick={() => (scheduling = { preview: p, command: confirmText })}>Schedule…</Button>
      </div>
    </section>
  {/if}

  {#if poll}
    <section class="results" aria-labelledby="{uid}-r">
      <h4 id="{uid}-r" class="body strong">Run</h4>
      {#if poll.error}<p class="lr-field__error" role="alert">{poll.error}</p>{/if}
      {#if !detail}
        {#if !poll.error}<p class="small muted" role="status">Loading the run…</p>{/if}
      {:else}
        {@const r = detail.run}
        <p class="small" role="status">
          {runStatusText[r.status]}. Started <time datetime={r.startedAt}>{relativeTime(new Date(r.startedAt))}</time> by
          <span class="mono-small">{r.username}</span>{r.scheduled ? ', from a schedule,' : ''} on {r.hostCount} {r.hostCount === 1 ? 'host' : 'hosts'}{r.confirmedEnvironment ? ', prod confirmed' : ''}{r.confirmedDestructive ? ', destructive confirmed' : ''}.
        </p>
        <div class="actions">
          {#if r.status === 'running'}<Button variant="danger" disabled={cancelling} onclick={cancel}>Cancel run</Button>{/if}
          <Button variant="ghost" onclick={() => { poll?.stop(); poll = null; }}>Close</Button>
        </div>
        {#if detail.runbook}
          <RunbookResults {workspace} run={r.id} runbook={detail.runbook} hosts={detail.hosts} />
        {:else}
          <table class="lr-hosttable">
            <thead>
              <tr><th scope="col">Host</th><th scope="col">Result</th><th scope="col">Duration</th></tr>
            </thead>
            <tbody>
              {#each detail.hosts as h (h.hostId)}
                <tr>
                  <td><span class="mono-small">{h.hostName}</span> <EnvironmentTag environment={h.environment} /></td>
                  <td>
                    <Badge status={resultBadge[resultOf(h)]} label={hostStatusText[h.status]} />
                    {#if h.reason && h.status !== 'done'}<span class="small">{reasonText(h.reason)}</span>{/if}
                  </td>
                  <td class="small">{duration(h.startedAt, h.endedAt)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        {/if}
      {/if}
    </section>
  {/if}
</section>

{#if confirming && preview}
  <ConfirmDialog preview={asRunPreview(preview)} command={confirmText} {send} onClose={() => (confirming = false)} />
{/if}

{#if scheduling}
  <ScheduleDialog
    {workspace}
    preview={scheduling.preview}
    command={scheduling.command}
    replace={replacing}
    {admin}
    onUsed={() => (preview = null)}
    onSaved={(s) => ((scheduled = s.id), (scheduling = null), (replacing = null))}
    onClose={() => (scheduling = null)}
  />
{/if}

<style>
  .run,
  .preview,
  .results {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-3);
    min-width: 0;
  }

  .preview,
  .results {
    align-self: stretch;
    padding: var(--space-4);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
  }

  h3,
  h4,
  h5,
  p {
    margin: 0;
  }

  .muted {
    color: var(--ink-200);
  }

  .strong {
    font-weight: 600;
  }

  .targets {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    border: 0;
    padding: 0;
  }

  .steps,
  .batches {
    align-self: stretch;
    margin: 0;
    padding-left: var(--space-5);
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .command {
    margin: var(--space-1) 0 0;
    padding: var(--space-3);
    max-height: 12rem;
    overflow: auto;
    background: var(--bg-100);
    border-radius: var(--radius-sm);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .actions {
    display: flex;
    gap: var(--space-3);
  }

  tr.prod td:first-child {
    box-shadow: inset 3px 0 0 var(--env-prod);
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
  }
</style>
