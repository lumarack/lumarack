<!--
  The schedules of a workspace (R0.17, T207, T208): commands and runbooks
  that run at a set time. A user sees their own, a workspace admin all. A
  schedule is made from a preview on Run command or Runbooks.
-->
<script lang="ts">
  import { goto, replaceState } from '$app/navigation';
  import { errorText, getApi } from '../api';
  import { refusal, utc } from '../audit/api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import NoWorkspace from '../components/NoWorkspace.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import { handOffAgain } from '../macros/handoff';
  import { pages } from '../pages';
  import { escapeControls } from '../runs/text';
  import TotpNotice from '../totp/Notice.svelte';
  import { listWorkspaces, type Workspace } from '../workspace/api';
  import AllowedHosts from './AllowedHosts.svelte';
  import {
    deleteSchedule,
    getSchedule,
    listSchedules,
    pauseSchedule,
    resumeSchedule,
    runSchedule,
    type Confirm,
    type Entry,
    type Schedule,
  } from './api';
  import ConfirmSchedule, { type Action } from './ConfirmSchedule.svelte';
  import ScheduleDialog from './ScheduleDialog.svelte';
  import { inZone, isOver, reasonWords, resultText, stateOf } from './words';

  const api = getApi();

  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let startError = $state('');
  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let list = $state<Schedule[] | null>(null);
  let error = $state('');
  let message = $state('');
  let opened = $state<{ schedule: Schedule; history: Entry[] } | null>(null);
  let openId = $state('');
  let asking = $state<{ action: Action; schedule: Schedule } | null>(null);
  let editing = $state<Schedule | null>(null);
  let startedRun = $state('');
  let gen = 0;

  const admin = $derived(!!current && current.role === 'admin' && !current.limited);
  const link = (href: string, extra: Record<string, string> = {}) => `${href}?${new URLSearchParams({ w: current?.id ?? '', ...extra })}`;
  const show = (t: string) => escapeControls(t);
  const what = (s: Schedule) => (s.kind === 'runbook' ? `Runbook ${s.runbookName}, revision ${s.revision}` : 'Command');
  const count = (n: number) => (n === 1 ? '1 host' : `${n} hosts`);

  async function start() {
    phase = 'loading';
    const res = await listWorkspaces(api);
    if (!res.ok) {
      startError = errorText(res);
      phase = 'failed';
      return;
    }
    workspaces = res.data;
    phase = 'ready';
    const q = new URL(location.href).searchParams;
    const ws = workspaces.find((w) => w.id === q.get('w')) ?? workspaces.find((w) => w.runFleet) ?? workspaces[0];
    if (!ws) return;
    const wanted = q.get('schedule');
    await open(ws);
    if (wanted && current?.id === ws.id) await openSchedule(wanted);
  }

  async function open(ws: Workspace) {
    gen++;
    current = ws;
    list = null;
    opened = null;
    openId = '';
    asking = editing = null;
    [error, message, startedRun] = ['', '', ''];
    const url = new URL(location.href);
    url.search = '';
    url.searchParams.set('w', ws.id);
    try {
      if (url.href !== location.href) replaceState(url, {});
    } catch {
      // Before the router starts.
    }
    if (ws.runFleet) await reload();
  }

  async function reload() {
    if (!current) return;
    const at = gen;
    const res = await listSchedules(api, current.id);
    if (at !== gen) return;
    if (res.ok) {
      list = res.data;
      error = '';
    } else error = refusal(res, 'schedules');
    if (openId) await openSchedule(openId);
  }

  async function openSchedule(id: string) {
    if (!current) return;
    const at = gen;
    openId = id;
    const res = await getSchedule(api, current.id, id);
    if (at !== gen || openId !== id) return;
    if (res.ok) opened = res.data;
    else {
      opened = null;
      openId = '';
      if (res.status !== 404) error = errorText(res);
    }
  }

  function pick(event: Event) {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) void open(ws);
  }

  async function pause(s: Schedule) {
    if (!current) return;
    [error, message] = ['', ''];
    const res = await pauseSchedule(api, current.id, s.id);
    const said = res.ok ? '' : errorText(res);
    await reload();
    if (said) error = said;
    else message = `${s.name} is paused.`;
  }

  async function send(confirm: Confirm): Promise<string | null> {
    if (!current || !asking) return null;
    const { action, schedule: s } = asking;
    [error, message, startedRun] = ['', '', ''];
    if (action === 'run') {
      const res = await runSchedule(api, current.id, s.id, confirm);
      if (!res.ok) return fail(errorText(res));
      startedRun = res.data;
      message = `${s.name} was started.`;
    } else {
      const res = action === 'resume' ? await resumeSchedule(api, current.id, s.id, confirm) : await deleteSchedule(api, current.id, s.id);
      if (!res.ok) return fail(errorText(res));
      message = action === 'resume' ? `${s.name} is on again.` : `${s.name} was deleted.`;
      if (action === 'delete') {
        openId = '';
        opened = null;
      }
    }
    asking = null;
    await reload();
    return null;
  }

  /** A refusal may have stopped the schedule: the page is read again. */
  function fail(text: string): string {
    void reload();
    return text;
  }

  function resume(s: Schedule) {
    asking = { action: 'resume', schedule: s };
  }

  /** Takes what the schedule ran to the page that previews it. */
  function previewAgain(s: Schedule) {
    if (!current) return;
    const hostIds = s.hosts.map((h) => h.id);
    handOffAgain({
      workspace: current.id,
      schedule: { id: s.id, name: s.name, cron: s.cron, once: s.once, zone: s.zone, notify: s.notify, prod: s.prod },
      command: s.command,
      runbookId: s.runbookId,
      params: { ...s.params },
      hostIds,
    });
    if (s.kind === 'runbook') return void goto(link('/runbooks', { runbook: s.runbookId }));
    const q = new URLSearchParams({ w: current.id });
    for (const id of hostIds) q.append('host', id);
    void goto(`/runs?${q}`);
  }

  function saved() {
    editing = null;
    message = 'Saved.';
    void reload();
  }

  void start();
</script>

{#snippet state(s: Schedule)}
  <Badge {...stateOf(s)} />
  {#if s.state === 'stopped'}<div class="small strong">Stopped, because {reasonWords(s.reason)}.</div>
  {:else if isOver(s) && s.reason !== 'done'}<div class="small strong">It did not run, because {reasonWords(s.reason)}.</div>{/if}
{/snippet}

<main class="schedules lr-page">
  <PageHeader title={pages.schedules.label} icon={pages.schedules.icon} description="Commands and runbooks that run at a set time, again and again or once.">
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="schedules-workspace">Workspace</label>
        <select id="schedules-workspace" class="lr-input" value={current?.id} onchange={pick}>
          {#each workspaces as w (w.id)}<option value={w.id}>{w.name} ({w.role})</option>{/each}
        </select>
      </div>
    {/if}
  </PageHeader>

  <TotpNotice workspace={current?.id} />

  {#if phase === 'loading'}
    <p class="small muted" role="status">Loading workspaces…</p>
  {:else if phase === 'failed'}
    <p class="lr-field__error" role="alert">{startError}</p>
    <Button onclick={start}>Try again</Button>
  {:else if !current}
    <EmptyState icon={pages.schedules.icon} text="No workspace yet"><NoWorkspace /></EmptyState>
  {:else if !current.runFleet}
    <p class="small muted">Scheduling commands needs the admin role or a grant from a workspace admin.</p>
  {:else}
    <p class="small">
      To make a schedule, preview a command on <a href={link('/runs')}>Run command</a> or a <a href={link('/runbooks')}>runbook</a>, then choose “Schedule…”.
    </p>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    {#if message}
      <p class="small" role="status">
        {message}{#if startedRun}{' '}<a href={link('/runs', { run: startedRun })}>See its results</a>{/if}
      </p>
    {/if}

    {#if list === null}
      {#if !error}<p class="small muted" role="status">Loading the schedules…</p>{/if}
    {:else if list.length === 0}
      <EmptyState icon={pages.schedules.icon} text="No schedule yet." />
    {:else}
      <div class="scroll">
        <table class="lr-hosttable" aria-label="Schedules">
          <thead>
            <tr>
              <th scope="col">Name</th>
              <th scope="col">What</th>
              <th scope="col">Hosts</th>
              <th scope="col">When</th>
              <th scope="col">Next run</th>
              <th scope="col">Last result</th>
              <th scope="col">State</th>
              <th scope="col">Owner</th>
            </tr>
          </thead>
          <tbody>
            {#each list as s (s.id)}
              <tr>
                <td>
                  <button type="button" class="lr-btn lr-btn--ghost" aria-current={openId === s.id ? 'true' : undefined} onclick={() => openSchedule(s.id)}>{show(s.name)}</button>
                </td>
                <td>{show(what(s))}</td>
                <td>{count(s.hosts.length)}</td>
                <td>{s.words || s.cron} <span class="muted">({s.zone})</span></td>
                <td class="small">{s.state === 'active' ? inZone(s.next, s.zone) : '—'}</td>
                <td class="small">{s.last ? resultText(s.last) : 'Not run yet'}</td>
                <td>{@render state(s)}</td>
                <td class="mono-small">{s.owner}{s.mine ? ' (you)' : ''}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    {#if opened}
      {@const s = opened.schedule}
      <section class="detail" aria-labelledby="schedule-title">
        <h2 class="heading-2" id="schedule-title">{show(s.name)}</h2>
        <div>{@render state(s)}</div>
        <p class="small">
          {show(what(s))}. {s.words || s.cron} ({s.zone}).
          {s.state === 'active' ? `Next run ${inZone(s.next, s.zone)}.` : ''}
          {s.once && s.reason === 'done' ? 'It ran once and does not run again by itself.' : ''}
          Runs with the rights of <span class="mono-small">{s.owner}</span>.
          {s.notify ? 'The alert channels are told when a run fails.' : ''}
        </p>
        <div class="actions">
          {#if s.mine && s.state !== 'stopped'}<Button variant="primary" onclick={() => (asking = { action: 'run', schedule: s })}>Run now</Button>{/if}
          {#if s.state === 'active'}<Button onclick={() => pause(s)}>Pause</Button>{/if}
          {#if s.mine && s.state !== 'active' && s.reason !== 'changed' && !isOver(s)}<Button onclick={() => resume(s)}>Resume</Button>{/if}
          {#if s.mine && s.reason !== 'changed'}<Button onclick={() => (editing = s)}>{isOver(s) ? 'New time' : 'Edit'}</Button>{/if}
          {#if s.mine && s.reason === 'changed'}<Button variant="primary" onclick={() => previewAgain(s)}>Preview again</Button>{/if}
          <Button variant="danger" onclick={() => (asking = { action: 'delete', schedule: s })}>Delete</Button>
          <Button variant="ghost" onclick={() => ((opened = null), (openId = ''))}>Close</Button>
        </div>
        {#if s.reason === 'changed'}
          <p class="small">
            {s.mine
              ? '“Preview again” opens what it ran. Check the hosts, preview, and choose “Schedule…” to confirm it.'
              : 'Only its owner can confirm it again.'}
          </p>
        {/if}
        {#if s.kind === 'command'}
          {#if s.command}<pre class="mono-small command" aria-label="Command">{show(s.command)}</pre>{/if}
        {:else}
          {#if Object.keys(s.params).length}
            <ul class="small" aria-label="Parameters">
              {#each Object.entries(s.params) as [k, v] (k)}<li class="mono-small">{show(k)} = {show(v)}</li>{/each}
            </ul>
          {/if}
        {/if}
        <h3 class="label">Hosts</h3>
        <ul class="small" aria-label="Hosts of the schedule">
          {#each s.hosts as h (h.id)}
            <li><a class="mono-small" href={link('/', { host: h.id })}>{h.name}</a> <span class="mono-small muted">{h.address}{h.port ? `:${h.port}` : ''}</span></li>
          {/each}
        </ul>
        <h3 class="label">History</h3>
        {#if opened.history.length === 0}
          <p class="small muted">Not run yet.</p>
        {:else}
          <div class="scroll">
            <table class="lr-hosttable" aria-label="History">
              <thead><tr><th scope="col">Time</th><th scope="col">Result</th><th scope="col">Run</th></tr></thead>
              <tbody>
                {#each opened.history as e, i (i)}
                  <tr>
                    <td class="mono-small">{e.at ? utc(e.at) : '—'}</td>
                    <td class="small">{resultText(e)}</td>
                    <td>{#if e.runId}<a href={link('/runs', { run: e.runId })}>Results <span class="lr-visually-hidden">of {e.at ? utc(e.at) : ''}</span></a>{/if}</td>
                  </tr>
                {/each}
              </tbody>
            </table>
          </div>
        {/if}
      </section>
    {/if}

    {#if admin}
      {#key current.id}<AllowedHosts workspace={current.id} />{/key}
    {/if}
  {/if}
</main>

{#if asking}
  <ConfirmSchedule action={asking.action} schedule={asking.schedule} {send} onClose={() => (asking = null)} />
{/if}

{#if editing && current}
  <ScheduleDialog workspace={current.id} preview={null} replace={editing} {admin} onSaved={saved} onClose={() => (editing = null)} />
{/if}

<style>
  .schedules {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  .schedules p,
  h2,
  h3 {
    margin: 0;
  }

  .scroll {
    flex: none;
    overflow-x: auto;
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
    vertical-align: top;
  }

  .detail {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    flex: none;
    padding: var(--space-4);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .detail ul {
    margin: 0;
    padding-left: var(--space-4);
    max-height: 12rem;
    overflow: auto;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-3);
  }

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

  .strong {
    font-weight: 600;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
