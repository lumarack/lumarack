<!--
  Run Command (T9.3c): pick targets, write one command, preview the hosts
  the server resolved (prod marked, hosts that cannot run with their
  reasons), confirm, then follow the run in a live results grid. Also the
  run history, cancel, re-run of the failed hosts and the output viewer.
  The server decides everything: who may run (run_fleet), which hosts,
  the confirmations, and who may read a run.
-->
<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import { pages } from '../pages';
  import NoWorkspace from '../components/NoWorkspace.svelte';
  import { replaceState } from '$app/navigation';
  import { onDestroy, tick } from 'svelte';
  import { errorText, getApi, type ApiError } from '../api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { relativeTime } from '../time';
  import { listWorkspaces, type Workspace } from '../workspace/api';
  import { takeAgain, takeHandoff, type Again, type Handoff } from '../macros/handoff';
  import ScheduleDialog from '../schedules/ScheduleDialog.svelte';
  import {
    cancelRun,
    concurrencyRange,
    defaultConcurrency,
    defaultTimeout,
    listRuns,
    maxCommandBytes,
    preview as previewRun,
    startRun,
    timeoutRange,
    type Preview,
    type RunHost,
    type RunInfo,
    type Targets,
  } from './api';
  import CommandEditor from './CommandEditor.svelte';
  import ConfirmDialog from './ConfirmDialog.svelte';
  import RunbookResults from '../runbooks/RunbookResults.svelte';
  import OutputViewer from './OutputViewer.svelte';
  import { RunPoll } from './poll.svelte';
  import Results from './Results.svelte';
  import TargetPicker, { type Initial } from './TargetPicker.svelte';
  import { byteLength, escapeControls } from './text';
  import { reasonText, rerunnable, runStatusText } from './words';
  import TotpNotice from '../totp/Notice.svelte';

  const api = getApi();

  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let error = $state('');

  let initial = $state<Initial>({ mode: 'hosts' });
  /** Changes to start the picker again with a new initial pick (a re-run). */
  let pickerGen = $state(0);
  let targets = $state<Targets | null>(null);
  let command = $state('');
  let concurrency = $state(defaultConcurrency);
  let timeoutSeconds = $state(defaultTimeout);
  let rerunOf = $state('');
  /**
   * The macro this command came from (T9.5), handed over by the workspace
   * page. It is named in the run's audit event only while the command is
   * the text the macro gave; any edit makes it the user's own command.
   */
  let fromMacro = $state<(Handoff & Required<Pick<Handoff, 'macro' | 'name'>>) | null>(null);
  /** The command was filled in by the assistant (R0.12); said until another is picked. */
  let fromAssistant = $state(false);
  const macroRef = $derived(fromMacro && fromMacro.command === command ? fromMacro.macro : undefined);

  let preview = $state<Preview | null>(null);
  /** What the preview was made for; any change to it drops the preview. */
  let previewKey = '';
  let previewing = $state(false);
  let previewError = $state('');
  let confirming = $state(false);
  /** The preview that is being scheduled (R0.17); kept while its dialog is open. */
  let scheduling = $state<{ preview: Preview; command: string } | null>(null);
  /** A schedule that stopped, previewed here to be confirmed again. */
  let again = $state<Again | null>(null);
  let scheduled = $state('');
  let composer = $state<HTMLElement>();

  let runs = $state<RunInfo[]>([]);
  let runsError = $state('');
  let poll = $state<RunPoll | null>(null);
  let cancelling = $state(false);
  let viewing = $state<RunHost | null>(null);
  let gen = 0;

  const detail = $derived(poll?.detail ?? null);
  const canRun = $derived(!!current?.runFleet);
  const inputKey = $derived(JSON.stringify([targets, command, concurrency, timeoutSeconds, rerunOf]));
  const commandOk = $derived(command.trim() !== '' && byteLength(command) <= maxCommandBytes && !command.includes('\0'));
  const optionsOk = $derived(
    Number.isInteger(concurrency) &&
      concurrency >= concurrencyRange[0] &&
      concurrency <= concurrencyRange[1] &&
      Number.isInteger(timeoutSeconds) &&
      timeoutSeconds >= timeoutRange[0] &&
      timeoutSeconds <= timeoutRange[1],
  );
  const failedHosts = $derived(detail && detail.run.status !== 'running' ? detail.hosts.filter(rerunnable) : []);

  // A preview belongs to what it was made for: editing anything drops it.
  $effect(() => {
    if (preview && inputKey !== previewKey) preview = null;
  });

  async function start() {
    phase = 'loading';
    const res = await listWorkspaces(api);
    if (!res.ok) {
      error = errorText(res);
      phase = 'failed';
      return;
    }
    workspaces = res.data;
    phase = 'ready';
    const params = new URL(location.href).searchParams;
    const ws = workspaces.find((w) => w.id === params.get('w')) ?? workspaces.find((w) => w.runFleet) ?? workspaces[0];
    if (!ws) return;
    const hostIds = params.getAll('host').filter((h) => h !== '');
    const folder = params.get('folder');
    const smart = params.get('smart');
    initial = smart ? { mode: 'smart', smart } : folder ? { mode: 'folder', folder } : { mode: 'hosts', hostIds };
    const h = takeHandoff(ws.id);
    if (h) {
      if (h.macro) fromMacro = { ...h, macro: h.macro, name: h.name ?? '' };
      else fromAssistant = true;
      command = h.command;
    }
    const a = takeAgain(ws.id);
    if (a && !a.runbookId) {
      again = a;
      command = a.command;
    }
    await open(ws, params.get('run'));
  }

  async function open(ws: Workspace, followId: string | null = null) {
    const at = ++gen;
    current = ws;
    follow(null);
    preview = null;
    scheduling = null;
    scheduled = '';
    runs = [];
    [runsError, previewError] = ['', ''];
    if (at > 1) {
      initial = { mode: 'hosts' };
      pickerGen++;
      fromMacro = null;
      fromAssistant = false;
      again = null;
    }
    writeURL(ws.id, followId);
    const list = await listRuns(api, ws.id);
    if (at !== gen) return;
    if (list.ok) runs = list.data;
    else runsError = errorText(list);
    // A run named in the URL is read even if the list does not hold it; the server decides.
    if (followId) follow(followId);
  }

  function writeURL(ws: string, run: string | null) {
    const url = new URL(location.href);
    url.search = '';
    url.searchParams.set('w', ws);
    if (run) url.searchParams.set('run', run);
    try {
      if (url.href !== location.href) replaceState(url, {});
    } catch {
      // Before the router starts.
    }
  }

  function pick(event: Event) {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) void open(ws);
  }

  /** Shows one run, polling it while it runs; null shows none. */
  function follow(id: string | null) {
    poll?.stop();
    viewing = null;
    cancelling = false;
    poll = id && current ? new RunPoll(api, current.id, id) : null;
    poll?.start();
    if (current) writeURL(current.id, id);
  }

  async function reloadRuns() {
    if (!current) return;
    const at = gen;
    const res = await listRuns(api, current.id);
    if (at !== gen) return;
    if (res.ok) {
      runs = res.data;
      runsError = '';
    } else runsError = errorText(res);
  }

  // The history catches up when the followed run ends.
  let lastStatus: string | null = null;
  $effect(() => {
    const s = detail?.run.status ?? null;
    if (lastStatus === 'running' && s !== null && s !== 'running') void reloadRuns();
    lastStatus = s;
  });

  async function makePreview() {
    if (!current || !targets || !commandOk || !optionsOk || previewing) return;
    const at = gen;
    const key = inputKey;
    previewing = true;
    previewError = '';
    scheduled = '';
    preview = null;
    const res = await previewRun(api, current.id, { command, targets, concurrency, timeoutSeconds, rerunOf: rerunOf || undefined, macro: macroRef });
    previewing = false;
    if (at !== gen) return;
    if (!res.ok) {
      previewError = res.code === 'no_runnable_hosts' ? 'None of these hosts can run the command.' : errorText(res);
      return;
    }
    previewKey = key;
    preview = res.data;
  }

  function startError(res: ApiError): string {
    switch (res.code) {
      case 'preview_gone':
        return 'The preview expired or was already used. Preview again.';
      case 'targets_changed':
        return 'The hosts changed since the preview. Preview again to see the new list.';
      default:
        return `${errorText(res)} Preview again to retry.`;
    }
  }

  /** Starts the previewed run. The preview is used up by this attempt, refused or not. */
  async function send(confirmEnvironment: string, confirmDestructive: boolean): Promise<string | null> {
    if (!current || !preview) return 'Preview again.';
    const at = gen;
    const res = await startRun(api, current.id, preview.previewId, confirmEnvironment, confirmDestructive);
    if (at !== gen) return null;
    confirming = false;
    preview = null;
    if (!res.ok) {
      previewError = startError(res);
      return previewError;
    }
    rerunOf = '';
    follow(res.data);
    void reloadRuns();
    return null;
  }

  async function cancel() {
    if (!current || !poll || cancelling) return;
    const p = poll;
    cancelling = true;
    const res = await cancelRun(api, current.id, p.id);
    if (poll !== p) return;
    cancelling = false;
    if (!res.ok) p.error = errorText(res);
    await p.refresh(true);
  }

  /** "Re-run failed": a new preview of the same command on the hosts that failed or never ran. */
  async function rerunFailed() {
    if (!detail || failedHosts.length === 0) return;
    initial = { mode: 'hosts', hostIds: failedHosts.map((h) => h.hostId) };
    targets = { hostIds: initial.hostIds! };
    command = detail.command;
    concurrency = detail.run.concurrency;
    timeoutSeconds = Math.round(detail.run.timeoutSeconds) || defaultTimeout;
    rerunOf = detail.run.id;
    pickerGen++;
    await tick();
    composer?.scrollIntoView?.({ block: 'start' });
    await makePreview();
  }

  function clearRerun() {
    rerunOf = '';
  }

  onDestroy(() => poll?.stop());
  void start();
</script>

{#snippet when(iso: string | null)}
  {#if iso}<time datetime={iso} title={new Date(iso).toLocaleString()}>{relativeTime(new Date(iso))}</time>{/if}
{/snippet}

<main class="runs lr-page">
  <PageHeader
    title={pages.runs.label}
    icon={pages.runs.icon}
    description="Run one command on many hosts and read each result."
  >
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="runs-workspace">Workspace</label>
        <select id="runs-workspace" class="lr-input" value={current?.id} onchange={pick}>
          {#each workspaces as w (w.id)}<option value={w.id}>{w.name} ({w.role})</option>{/each}
        </select>
      </div>
    {/if}
  </PageHeader>

  <TotpNotice workspace={current?.id} />

  {#if phase === 'loading'}
    <p class="small muted" role="status">Loading workspaces…</p>
  {:else if phase === 'failed'}
    <p class="lr-field__error" role="alert">{error}</p>
    <Button onclick={start}>Try again</Button>
  {:else if !current}
    <EmptyState icon={pages.runs.icon} text="No workspace yet"><NoWorkspace /></EmptyState>
  {:else}
    {#if canRun}
      <section class="composer" aria-labelledby="runs-new" bind:this={composer}>
        <h2 id="runs-new" class="heading-2">New run</h2>
        {#key `${current.id}:${pickerGen}`}
          <TargetPicker workspace={current.id} {initial} bind:value={targets} />
        {/key}
        <CommandEditor bind:value={command} disabled={previewing} />
        {#if again}
          <p class="small" role="status">
            This is what the schedule {again.schedule.name} ran. Check the hosts, preview, and choose “Schedule…” to confirm it again.
            <Button variant="ghost" onclick={() => (again = null)}>Make it a new schedule instead</Button>
          </p>
        {/if}
        {#if fromAssistant}
          <p class="small" role="status">This command came from the assistant. Read it before you run it.</p>
        {/if}
        {#if fromMacro}
          <p class="small" role="status">
            {macroRef
              ? `From macro ${fromMacro.name}, revision ${fromMacro.macro.revision}: the run's audit event names it.`
              : `Edited after it came from macro ${fromMacro.name}: it runs as your own command.`}
          </p>
        {/if}
        <div class="options">
          <div class="lr-field">
            <label class="lr-field__label" for="runs-concurrency">Hosts at a time</label>
            <input id="runs-concurrency" class="lr-input" type="number" min={concurrencyRange[0]} max={concurrencyRange[1]} step="1" bind:value={concurrency} />
          </div>
          <div class="lr-field">
            <label class="lr-field__label" for="runs-timeout">Timeout per host (seconds)</label>
            <input id="runs-timeout" class="lr-input" type="number" min={timeoutRange[0]} max={timeoutRange[1]} step="1" bind:value={timeoutSeconds} />
          </div>
        </div>
        {#if !optionsOk}
          <p class="lr-field__error" role="alert">
            Run {concurrencyRange[0]} to {concurrencyRange[1]} hosts at a time, each for {timeoutRange[0]} to {timeoutRange[1]} seconds.
          </p>
        {/if}
        {#if rerunOf}
          <p class="small">
            Re-runs the failed hosts of an earlier run. <Button variant="ghost" onclick={clearRerun}>Make it a new run</Button>
          </p>
        {/if}
        <Button variant="primary" disabled={!targets || !commandOk || !optionsOk || previewing} onclick={makePreview}>
          {previewing ? 'Resolving hosts…' : 'Preview hosts'}
        </Button>
        {#if previewError}<p class="lr-field__error" role="alert">{previewError}</p>{/if}
        {#if scheduled}
          <p class="small" role="status">
            The schedule was saved. <a href="/schedules?{new URLSearchParams({ w: current.id, schedule: scheduled })}">Open it</a>
          </p>
        {/if}

        {#if preview}
          {@const p = preview}
          <section class="preview" aria-labelledby="runs-preview">
            <h3 id="runs-preview" class="body strong">
              Runs on {p.hosts.length} {p.hosts.length === 1 ? 'host' : 'hosts'}{p.skipped.length ? `; ${p.skipped.length} cannot run` : ''}
            </h3>
            <pre class="mono-small command" aria-label="Previewed command">{escapeControls(command)}</pre>
            {#if p.prod}<p class="small"><EnvironmentTag environment="prod" /> Prod hosts are in the list; the run needs you to type prod.</p>{/if}
            {#if p.destructive}<p class="small"><Badge status="crit" label="Destructive" /> The command needs a second confirmation.</p>{/if}
            <p class="small muted">
              {p.hosts.length} audited SSH logins, {p.concurrency} at a time. The preview is valid until {new Date(p.expiresAt).toLocaleTimeString()}
              and for one run attempt.
            </p>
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
              <h4 class="label">Cannot run</h4>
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
              <Button onclick={() => (scheduling = { preview: p, command })}>Schedule…</Button>
            </div>
          </section>
        {/if}
      </section>
    {:else}
      <p class="small muted">
        Running commands on many hosts needs the admin role or a grant from a workspace admin. You can still see your earlier runs here.
      </p>
    {/if}

    {#if poll}
      <section class="run" aria-labelledby="runs-run">
        <h2 id="runs-run" class="heading-2">Run</h2>
        {#if poll.error}<p class="lr-field__error" role="alert">{poll.error}</p>{/if}
        {#if !detail}
          {#if !poll.error}<p class="small muted" role="status">Loading the run…</p>{/if}
        {:else}
          {@const r = detail.run}
          <p class="small" role="status">
            {runStatusText[r.status]}. Started {@render when(r.startedAt)} by <span class="mono-small">{r.username}</span>{r.scheduled ? ', from a schedule,' : ''} on {r.hostCount}
            {r.hostCount === 1 ? 'host' : 'hosts'}{r.confirmedEnvironment ? ', prod confirmed' : ''}{r.confirmedDestructive ? ', destructive confirmed' : ''}.
          </p>
          {#if detail.runbook}
            <p class="small">
              This run came from the runbook <span class="mono-small">{escapeControls(detail.runbook.name)}</span>, revision {detail.runbook.revision}. Its steps
              are shown below by host; it cannot be re-run from here.
            </p>
          {:else}
            <pre class="mono-small command" aria-label="Command">{escapeControls(detail.command)}</pre>
          {/if}
          <div class="actions">
            {#if r.status === 'running'}
              <Button variant="danger" disabled={cancelling} onclick={cancel}>Cancel run</Button>
            {/if}
            {#if canRun && !detail.runbook && failedHosts.length > 0}
              <Button onclick={rerunFailed}>Re-run {failedHosts.length} failed {failedHosts.length === 1 ? 'host' : 'hosts'}…</Button>
            {/if}
            <Button variant="ghost" onclick={() => follow(null)}>Close</Button>
          </div>
          {#if current && detail.runbook}
            <RunbookResults workspace={current.id} run={r.id} runbook={detail.runbook} hosts={detail.hosts} />
          {:else if current}
            <Results workspace={current.id} run={r.id} hosts={detail.hosts} onView={(h) => (viewing = h)} />
          {/if}
        {/if}
      </section>
    {/if}

    <section aria-labelledby="runs-history">
      <h2 id="runs-history" class="heading-2">Run history</h2>
      {#if runsError}
        <p class="lr-field__error" role="alert">{runsError}</p>
      {:else if runs.length === 0}
        <EmptyState icon={pages.runs.icon} text="No run that you can see in this workspace.">
          {canRun ? 'Choose hosts and a command above, then Preview hosts.' : 'Your own runs appear here.'}
        </EmptyState>
      {:else}
        <table class="lr-hosttable">
          <thead>
            <tr>
              <th scope="col">Started</th>
              <th scope="col">User</th>
              <th scope="col">Hosts</th>
              <th scope="col">Status</th>
              <th scope="col"><span class="lr-visually-hidden">Open</span></th>
            </tr>
          </thead>
          <tbody>
            {#each runs as r (r.id)}
              <tr>
                <td>{@render when(r.startedAt)}</td>
                <td><span class="mono-small">{r.username}</span>{r.scheduled ? ' (schedule)' : ''}</td>
                <td>{r.hostCount}{r.rerunOf ? ' (re-run)' : ''}</td>
                <td>{runStatusText[r.status]}</td>
                <td>
                  <Button variant="ghost" aria-current={poll?.id === r.id ? 'true' : undefined} onclick={() => follow(r.id)}>
                    Show results <span class="lr-visually-hidden">of the run started {new Date(r.startedAt).toLocaleString()}</span>
                  </Button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </section>
  {/if}
</main>

{#if confirming && preview}
  <ConfirmDialog {preview} {command} {send} onClose={() => (confirming = false)} />
{/if}

{#if scheduling && current}
  <ScheduleDialog
    workspace={current.id}
    preview={scheduling.preview}
    command={scheduling.command}
    replace={again?.schedule ?? null}
    admin={current.role === 'admin' && !current.limited}
    onUsed={() => (preview = null)}
    onSaved={(s) => ((scheduled = s.id), (scheduling = null), (again = null))}
    onClose={() => (scheduling = null)}
  />
{/if}

{#if viewing && current && poll}
  <OutputViewer workspace={current.id} run={poll.id} host={viewing} onClose={() => (viewing = null)} />
{/if}

<style>
  .runs {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-6);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  .runs p,
  h2,
  h3,
  h4 {
    margin: 0;
  }

  section {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-3);
    min-width: 0;
  }

  .preview {
    align-self: stretch;
    padding: var(--space-4);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
  }

  .muted {
    color: var(--ink-200);
  }

  .strong {
    font-weight: 600;
  }

  .options,
  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: var(--space-3);
  }

  .command {
    margin: 0;
    padding: var(--space-3);
    max-height: 12rem;
    overflow: auto;
    align-self: stretch;
    background: var(--bg-100);
    border-radius: var(--radius-sm);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  tr.prod td:first-child {
    box-shadow: inset 3px 0 0 var(--env-prod);
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
  }
</style>
