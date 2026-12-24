<!--
  The audit log (R0.14). An instance admin reads the whole instance's log and
  can check its hash chain; a workspace admin reads their workspace's events.
  The server decides both on every call. All text of an event is shown as text
  with control and invisible characters escaped.
-->
<script lang="ts">
  import { replaceState } from '$app/navigation';
  import { errorText, getApi } from '../api';
  import { listAllWorkspaces, type AdminWorkspace } from '../admin/workspaces-api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import { pages } from '../pages';
  import { escapeControls } from '../runs/text';
  import Download from '../save/Download.svelte';
  import { getShell } from '../shell';
  import { teamId } from '../team/team';
  import TotpNotice from '../totp/Notice.svelte';
  import { listWorkspaces, type Workspace } from '../workspace/api';
  import {
    emptyFilter,
    exportPath,
    listEvents,
    refusal,
    utc,
    verifyLog,
    type AuditEvent,
    type AuditFilter,
    type AuditView,
    type Ref,
    type Verdict,
  } from './api';
  import { actionSuggestions, actionWords, resultStatus, results, resultWords } from './words';

  const api = getApi();
  const shell = getShell();
  /** A team window has no routes of the server's administration. */
  const mayInstance = !teamId && (shell?.instanceAdmin() ?? false);
  /** The desktop's one user reads the log of their own instance. */
  const desktop = shell?.desktop?.() ?? false;

  const ranges = [
    { value: 'all', label: 'All time', hours: 0 },
    { value: 'day', label: 'Last 24 hours', hours: 24 },
    { value: 'week', label: 'Last 7 days', hours: 7 * 24 },
    { value: 'month', label: 'Last 30 days', hours: 30 * 24 },
    { value: 'custom', label: 'Between two times', hours: 0 },
  ];

  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let startError = $state('');
  /** The workspaces the user is admin of. */
  let own = $state<Workspace[]>([]);
  /** Every workspace, for the instance view's filter. */
  let all = $state<AdminWorkspace[]>([]);
  let view = $state<AuditView | null>(null);

  let range = $state('all');
  let from = $state('');
  let to = $state('');
  let user = $state('');
  let action = $state('');
  let host = $state('');
  let workspace = $state('');
  let result = $state('');
  let formError = $state('');
  /** The filter of what is on screen; paging and the export use it. */
  let applied = $state<AuditFilter>(emptyFilter);

  let events = $state<AuditEvent[] | null>(null);
  let next = $state(0);
  let loading = $state(false);
  let listError = $state('');
  let open = $state<Record<number, boolean>>({});

  let checking = $state(false);
  let verdict = $state<Verdict | null>(null);
  let verifyError = $state('');

  /** Changes with every new search; a late answer to an older one is dropped. */
  let gen = 0;

  const instance = $derived(view?.kind === 'instance');
  const show = (text: string) => escapeControls(text);
  const nameOf = (r: Ref | null) => (r ? show(r.name || r.id) : '—');

  async function start() {
    phase = 'loading';
    const res = await listWorkspaces(api);
    if (!res.ok && !mayInstance) {
      startError = errorText(res);
      phase = 'failed';
      return;
    }
    own = res.ok ? res.data.filter((w) => w.role === 'admin') : [];
    phase = 'ready';
    if (mayInstance) {
      openView({ kind: 'instance' });
      const list = await listAllWorkspaces(api);
      if (list.ok) all = list.data;
      return;
    }
    const wanted = new URL(location.href).searchParams.get('w');
    const ws = own.find((w) => w.id === wanted) ?? own[0];
    if (ws) openView({ kind: 'workspace', id: ws.id });
  }

  function openView(v: AuditView) {
    view = v;
    workspace = '';
    applied = { ...applied, workspace: '' };
    verdict = null;
    verifyError = '';
    if (v.kind === 'workspace') {
      const url = new URL(location.href);
      url.searchParams.set('w', v.id);
      try {
        if (url.href !== location.href) replaceState(url, {});
      } catch {
        // Before the router starts.
      }
    }
    void search();
  }

  function pickView(event: Event) {
    const id = (event.currentTarget as HTMLSelectElement).value;
    openView(id === '' ? { kind: 'instance' } : { kind: 'workspace', id });
  }

  /** A datetime-local value, which is the user's own time, as RFC 3339; null when it is not one. */
  function stamp(value: string): string | null {
    if (value === '') return '';
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }

  function apply(event: SubmitEvent) {
    event.preventDefault();
    formError = '';
    let times = { from: '', to: '' };
    const hours = ranges.find((r) => r.value === range)?.hours ?? 0;
    if (hours > 0) times.from = new Date(Date.now() - hours * 3_600_000).toISOString();
    if (range === 'custom') {
      const a = stamp(from);
      const b = stamp(to);
      if (a === null || b === null) {
        formError = 'Enter the times as date and time.';
        return;
      }
      if (a && b && a >= b) {
        formError = '“From” must be before “To”.';
        return;
      }
      times = { from: a, to: b };
    }
    applied = {
      ...times,
      user: user.trim(),
      action: action.trim().toLowerCase(),
      host: host.trim(),
      workspace: instance ? workspace : '',
      result,
    };
    void search();
  }

  async function search() {
    if (!view) return;
    const at = ++gen;
    events = null;
    next = 0;
    open = {};
    listError = '';
    loading = true;
    const res = await listEvents(api, view, applied);
    if (at !== gen) return;
    loading = false;
    if (res.ok) {
      events = res.data.events;
      next = res.data.next;
    } else listError = refusal(res, 'its audit log');
  }

  async function older() {
    if (!view || !events || loading || next === 0) return;
    const at = gen;
    loading = true;
    listError = '';
    const res = await listEvents(api, view, applied, next);
    if (at !== gen) return;
    loading = false;
    if (res.ok) {
      events = [...events, ...res.data.events];
      next = res.data.next;
    } else listError = refusal(res, 'its audit log');
  }

  async function check() {
    if (checking) return;
    checking = true;
    verdict = null;
    verifyError = '';
    const res = await verifyLog(api);
    checking = false;
    if (res.ok) verdict = res.data;
    else verifyError = errorText(res);
  }

  function detailsText(details: unknown): string {
    return show(JSON.stringify(details ?? {}, null, 2));
  }

  void start();
</script>

{#snippet who(label: string, r: Ref | null)}
  <dt>{label}</dt>
  <dd>
    {#if r}{r.name ? show(r.name) : 'No longer exists'} <span class="mono-small muted">{show(r.id)}</span>{:else}None{/if}
  </dd>
{/snippet}

<main class="audit lr-page">
  <PageHeader title={pages.audit.label} icon={pages.audit.icon} description="Who did what, and when. Events are only added, never changed.">
    {#if !desktop && view && (mayInstance ? own.length > 0 : own.length > 1)}
      <div class="lr-field">
        <label class="lr-field__label" for="audit-view">Show</label>
        <select id="audit-view" class="lr-input" value={view.kind === 'instance' ? '' : view.id} onchange={pickView}>
          {#if mayInstance}<option value="">All (the whole instance)</option>{/if}
          {#each own as w (w.id)}
            <option value={w.id}>{w.name}</option>
          {/each}
        </select>
      </div>
    {/if}
  </PageHeader>

  <TotpNotice workspace={view?.kind === 'workspace' ? view.id : undefined} />

  {#if phase === 'loading'}
    <p class="small muted" role="status">Loading…</p>
  {:else if phase === 'failed'}
    <p class="lr-field__error" role="alert">{startError}</p>
    <Button onclick={start}>Try again</Button>
  {:else if !view}
    <EmptyState icon={pages.audit.icon} text="No audit log to show">
      Only workspace admins and instance admins can read an audit log.
    </EmptyState>
  {:else}
    <form class="filters lr-formrow" aria-label="Filter events" onsubmit={apply}>
      <div class="lr-field">
        <label class="lr-field__label" for="audit-range">Time</label>
        <select id="audit-range" class="lr-input" bind:value={range}>
          {#each ranges as r (r.value)}
            <option value={r.value}>{r.label}</option>
          {/each}
        </select>
      </div>
      {#if range === 'custom'}
        <div class="lr-field">
          <label class="lr-field__label" for="audit-from">From (your time)</label>
          <input id="audit-from" class="lr-input" type="datetime-local" bind:value={from} />
        </div>
        <div class="lr-field">
          <label class="lr-field__label" for="audit-to">To (your time)</label>
          <input id="audit-to" class="lr-input" type="datetime-local" bind:value={to} />
        </div>
      {/if}
      <div class="lr-field">
        <label class="lr-field__label" for="audit-user">User</label>
        <input id="audit-user" class="lr-input" bind:value={user} maxlength="128" placeholder="Exact name" autocomplete="off" />
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="audit-action">Action starts with</label>
        <input id="audit-action" class="lr-input lr-input--mono" list="audit-actions" bind:value={action} maxlength="64" autocomplete="off" />
        <datalist id="audit-actions">
          {#each actionSuggestions as [value, label] (value)}
            <option {value}>{label}</option>
          {/each}
        </datalist>
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="audit-host">Host</label>
        <input id="audit-host" class="lr-input" bind:value={host} maxlength="128" placeholder="Exact name" autocomplete="off" />
      </div>
      {#if instance}
        <div class="lr-field">
          <label class="lr-field__label" for="audit-workspace">Workspace</label>
          <select id="audit-workspace" class="lr-input" bind:value={workspace}>
            <option value="">Any</option>
            {#each all as w (w.id)}
              <option value={w.id}>{w.name}</option>
            {/each}
          </select>
        </div>
      {/if}
      <div class="lr-field">
        <label class="lr-field__label" for="audit-result">Result</label>
        <select id="audit-result" class="lr-input" bind:value={result}>
          <option value="">Any</option>
          {#each results as [value, label] (value)}
            <option {value}>{label}</option>
          {/each}
        </select>
      </div>
      <Button type="submit" variant="primary">Apply filters</Button>
      {#if formError}<p class="lr-field__error" role="alert">{formError}</p>{/if}
    </form>

    <div class="actions">
      <Download checked from={exportPath(view, applied, 'csv')} name="lumarack-audit.csv" class="lr-btn lr-btn--secondary">Export CSV</Download>
      <Download checked from={exportPath(view, applied, 'json')} name="lumarack-audit.jsonl" class="lr-btn lr-btn--secondary">Export JSON</Download>
      {#if instance}
        <Button onclick={check} disabled={checking}>{checking ? 'Checking…' : 'Check the log'}</Button>
      {/if}
    </div>
    <p class="small muted">
      An export holds every event the applied filter matches, up to 100,000, and is itself recorded in the audit log.
    </p>

    {#if instance && verifyError}
      <p class="lr-field__error" role="alert">{verifyError}</p>
    {/if}
    {#if instance && verdict}
      <div class="verdict" role={verdict.ok ? 'status' : 'alert'}>
        {#if verdict.ok}
          <Badge status="ok" label="The log is intact" />
          <p class="small">
            All {verdict.events.toLocaleString('en-US')} events are in order, and none was changed or removed from between them.
            To notice later that the newest events were cut off, keep this value somewhere else:
          </p>
          <p class="mono-small value">{show(verdict.head)}</p>
        {:else}
          <Badge status="crit" label="The log is broken" />
          <p class="small">
            The chain breaks at event {verdict.brokenAt}: {show(verdict.reason)}. The {verdict.events.toLocaleString('en-US')} events
            before it are intact.
          </p>
          <p class="small">
            This means the database was changed outside Lumarack, or it is damaged. Do not rely on the events from there on. Keep a
            copy of the database as it is, compare it with a backup, and find out who had access to the server.
          </p>
        {/if}
      </div>
    {/if}

    {#if events && events.length > 0}
      <div class="scroll">
        <table class="lr-hosttable" aria-label="Audit events">
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">User</th>
              {#if instance}<th scope="col">Workspace</th>{/if}
              <th scope="col">Host or target</th>
              <th scope="col">Action</th>
              <th scope="col">Result</th>
              <th scope="col"><span class="lr-visually-hidden">Details</span></th>
            </tr>
          </thead>
          <tbody>
            {#each events as e (e.seq)}
              <tr>
                <td class="mono-small nowrap">{utc(e.time)}</td>
                <td>{nameOf(e.user)}</td>
                {#if instance}<td>{nameOf(e.workspace)}</td>{/if}
                <td class="target">{e.host?.name ? show(e.host.name) : show(e.target)}</td>
                <td>
                  {actionWords(e.action)}
                  <span class="mono-small muted raw">{show(e.action)}</span>
                </td>
                <td>
                  <Badge status={resultStatus(e.result)} label={show(resultWords(e.result))} />
                  {#if !e.intact}<Badge status="crit" label="Event was changed" />{/if}
                </td>
                <td>
                  <button
                    type="button"
                    class="lr-btn lr-btn--ghost"
                    aria-expanded={open[e.seq] === true}
                    aria-controls="event-{e.seq}"
                    aria-label="Details of event {e.seq}"
                    onclick={() => (open[e.seq] = !open[e.seq])}>Details</button
                  >
                </td>
              </tr>
              {#if open[e.seq]}
                <tr id="event-{e.seq}">
                  <td colspan={instance ? 7 : 6}>
                    <dl class="small">
                      <dt>Event number</dt>
                      <dd>{e.seq}</dd>
                      <dt>Time</dt>
                      <dd>{utc(e.time)} <span class="mono-small muted">{show(e.time)}</span></dd>
                      {@render who('User', e.user)}
                      {@render who('Workspace', e.workspace)}
                      {@render who('Host', e.host)}
                      <dt>Target</dt>
                      <dd class="mono-small">{show(e.target) || 'None'}</dd>
                      <dt>Action</dt>
                      <dd>{actionWords(e.action)} <span class="mono-small muted">{show(e.action)}</span></dd>
                      <dt>Result</dt>
                      <dd>{show(resultWords(e.result))} <span class="mono-small muted">{show(e.result)}</span></dd>
                      <dt>Integrity</dt>
                      <dd>{e.intact ? 'Matches its own hash' : 'Does not match its own hash: it was changed'}</dd>
                      <dt>Details</dt>
                      <dd><pre class="mono-small">{detailsText(e.details)}</pre></dd>
                    </dl>
                  </td>
                </tr>
              {/if}
            {/each}
          </tbody>
        </table>
      </div>
    {:else if events}
      <EmptyState icon={pages.audit.icon} text="No events match.">Choose a longer time or clear a filter.</EmptyState>
    {/if}

    {#if loading}
      <p class="small muted" role="status">Loading events…</p>
    {/if}
    {#if listError}
      <p class="lr-field__error" role="alert">{listError}</p>
      {#if !events}<div><Button onclick={search}>Try again</Button></div>{/if}
    {/if}
    {#if events && next > 0}
      <div><Button onclick={older} disabled={loading}>Load older</Button></div>
    {/if}
  {/if}
</main>

<style>
  .audit {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  .audit p {
    margin: 0;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
  }

  .actions :global(a) {
    text-decoration: none;
  }

  .verdict {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-2);
    padding: var(--space-4);
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-lg);
  }

  .value,
  .target,
  dd {
    overflow-wrap: anywhere;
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

  .nowrap {
    white-space: nowrap;
  }

  .raw {
    display: block;
  }

  .muted {
    color: var(--ink-200);
  }

  dl {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: var(--space-1) var(--space-4);
    margin: 0;
  }

  dt {
    color: var(--ink-200);
  }

  dd {
    margin: 0;
  }

  pre {
    margin: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
</style>
