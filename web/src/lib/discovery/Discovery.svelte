<!--
  The discovery page (T5.3 items 15 and 16): the workspace's allowed
  ranges, the scan form, the scheduled scans (T9.8b), the live progress of
  a run, its results with the marks of a scheduled run, and past runs. Only workspaces where the caller may edit are offered; adding and
  removing ranges is shown to admins only. The server decides every one.
-->
<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import { pages } from '../pages';
  import { replaceState } from '$app/navigation';
  import { onDestroy } from 'svelte';
  import { errorText, getApi } from '../api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import { relativeTime } from '../time';
  import { canEdit, listWorkspaces, type Workspace } from '../workspace/api';
  import AddDialog from './AddDialog.svelte';
  import {
    addRange,
    cancelRun,
    getRun,
    listRanges,
    listRuns,
    markSeen,
    removeRange,
    startRun,
    type Range,
    type Run,
    type RunStatus,
  } from './api';
  import { checkRange, checkScan } from './cidr';
  import { RunPoll } from './poll.svelte';
  import Results, { selectable } from './Results.svelte';
  import Schedules from './Schedules.svelte';
  import TotpNotice from '../totp/Notice.svelte';

  const api = getApi();

  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let error = $state('');

  let ranges = $state<Range[] | null>(null);
  let rangesError = $state('');
  let newRange = $state('');
  let rangeError = $state('');
  let rangeBusy = $state(false);

  let cidr = $state('');
  let scanError = $state('');
  let starting = $state(false);
  let cancelling = $state(false);

  let runs = $state<Run[]>([]);
  let runsError = $state('');
  let poll = $state<RunPoll | null>(null);
  let selected = $state<string[]>([]);
  let adding = $state(false);
  /** Changes on every workspace switch; a late answer for another one is dropped. */
  let gen = 0;

  const admin = $derived(current?.role === 'admin');
  const check = $derived(cidr.trim() && ranges ? checkScan(cidr, ranges.map((r) => r.cidr)) : null);
  const run = $derived(poll?.run ?? null);
  const pickedRows = $derived(run ? run.rows.filter((r) => selected.includes(r.address) && selectable(r)) : []);

  const statusText: Record<RunStatus, string> = {
    running: 'Running',
    done: 'Finished',
    cancelled: 'Cancelled; the results are partial',
    timed_out: 'Stopped after 10 minutes; the results are partial',
    failed: 'Failed',
    interrupted: 'Interrupted by a server restart',
  };

  async function start() {
    phase = 'loading';
    const res = await listWorkspaces(api);
    if (!res.ok) {
      error = errorText(res);
      phase = 'failed';
      return;
    }
    workspaces = res.data.filter((w) => canEdit(w.role));
    phase = 'ready';
    const wanted = new URL(location.href).searchParams.get('w');
    const ws = workspaces.find((w) => w.id === wanted) ?? workspaces[0];
    if (ws) await open(ws);
  }

  async function open(ws: Workspace) {
    const at = ++gen;
    current = ws;
    follow(null);
    ranges = null;
    runs = [];
    [rangesError, rangeError, scanError, runsError, newRange, cidr] = ['', '', '', '', '', ''];
    const url = new URL(location.href);
    url.searchParams.set('w', ws.id);
    try {
      if (url.href !== location.href) replaceState(url, {});
    } catch {
      // Before the router starts.
    }
    const [r, list] = await Promise.all([listRanges(api, ws.id), listRuns(api, ws.id)]);
    if (at !== gen) return;
    if (r.ok) ranges = r.data;
    else rangesError = errorText(r);
    if (list.ok) {
      runs = list.data;
      // A scan still running (from another tab or user) is followed at once.
      const live = list.data.find((x) => x.status === 'running');
      if (live) follow(live);
    } else runsError = errorText(list);
  }

  function pick(event: Event) {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) void open(ws);
  }

  /** Shows one run, polling it while it runs; null shows none. Opening a scheduled run with marks clears its badge. */
  function follow(r: Run | null) {
    poll?.stop();
    selected = [];
    adding = false;
    cancelling = false;
    poll = r && current ? new RunPoll(api, current.id, r.id, r) : null;
    poll?.start();
    if (r && current && !r.seen) void seen(current.id, r.id);
  }

  async function seen(ws: string, id: string) {
    const res = await markSeen(api, ws, id);
    if (!res.ok || ws !== current?.id) return;
    runs = runs.map((x) => (x.id === id ? { ...x, seen: true } : x));
    // The app shell's Discovery badge counts again.
    window.dispatchEvent(new CustomEvent('lumarack:discovery-seen'));
  }

  /** Shows a run named by a schedule: from the list, else read. */
  async function showRun(id: string) {
    if (!current) return;
    const listed = runs.find((x) => x.id === id);
    if (listed) {
      follow(listed);
      return;
    }
    const at = gen;
    const res = await getRun(api, current.id, id);
    if (at !== gen) return;
    if (res.ok) follow(res.data);
    else runsError = errorText(res);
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

  // The past runs list catches up when the followed run ends.
  let lastStatus: RunStatus | null = null;
  $effect(() => {
    const s = run?.status ?? null;
    if (lastStatus === 'running' && s !== null && s !== 'running') void reloadRuns();
    lastStatus = s;
  });

  async function scan(event: SubmitEvent) {
    event.preventDefault();
    if (!current || starting || !check?.ok) return;
    const at = gen;
    starting = true;
    scanError = '';
    const res = await startRun(api, current.id, check.cidr);
    starting = false;
    if (at !== gen) return;
    if (!res.ok) {
      scanError = errorText(res);
      return;
    }
    follow(res.data);
    void reloadRuns();
  }

  async function cancel() {
    if (!current || !poll || cancelling) return;
    const p = poll;
    cancelling = true;
    const res = await cancelRun(api, current.id, p.id);
    if (poll !== p) return;
    cancelling = false;
    if (!res.ok) p.error = errorText(res);
    void p.refresh();
  }

  async function allow(event: SubmitEvent) {
    event.preventDefault();
    if (!current || rangeBusy) return;
    const c = checkRange(newRange);
    if (!c.ok) {
      rangeError = c.reason;
      return;
    }
    const at = gen;
    rangeBusy = true;
    rangeError = '';
    const res = await addRange(api, current.id, c.cidr);
    rangeBusy = false;
    if (at !== gen) return;
    if (!res.ok) {
      rangeError = errorText(res);
      return;
    }
    newRange = '';
    ranges = [...(ranges ?? []), res.data];
  }

  async function disallow(r: Range) {
    if (!current || rangeBusy) return;
    const at = gen;
    rangeBusy = true;
    rangeError = '';
    const res = await removeRange(api, current.id, r.cidr);
    rangeBusy = false;
    if (at !== gen) return;
    if (res.ok) ranges = (ranges ?? []).filter((x) => x.cidr !== r.cidr);
    else rangeError = errorText(res);
  }

  function addClosed(added: boolean) {
    adding = false;
    if (added) {
      selected = [];
      // Reads the run again for its new "In inventory" marks.
      if (poll) {
        const p = poll;
        follow(p.run);
      }
    }
  }

  onDestroy(() => poll?.stop());
  void start();
</script>

{#snippet when(iso: string | null)}
  {#if iso}<time datetime={iso} title={new Date(iso).toLocaleString()}>{relativeTime(new Date(iso))}</time>{/if}
{/snippet}

<main class="discovery">
  <PageHeader
    title={pages.discovery.label}
    icon={pages.discovery.icon}
    description="Scan an allowed address range and add what answers to the inventory."
  >
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="disc-workspace">Workspace</label>
        <select id="disc-workspace" class="lr-input" value={current?.id} onchange={pick}>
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
  {:else if workspaces.length === 0}
    <EmptyState icon={pages.discovery.icon} text="Discovery needs the operator or admin role in a workspace.">
      Ask a workspace admin for one of these roles.
    </EmptyState>
  {:else}
    <section aria-labelledby="disc-ranges">
      <h2 id="disc-ranges" class="heading-2">Allowed ranges</h2>
      {#if rangesError}
        <p class="lr-field__error" role="alert">{rangesError}</p>
      {:else if !ranges}
        <p class="small muted" role="status">Loading ranges…</p>
      {:else if ranges.length === 0}
        <EmptyState icon={pages.discovery.icon} text="An admin must allow a range for discovery first.">
          {admin ? 'Enter a range below and choose Allow range.' : 'Ask a workspace admin to allow one.'}
        </EmptyState>
      {:else}
        <ul class="ranges">
          {#each ranges as r (r.cidr)}
            <li>
              <span class="mono-small">{r.cidr}</span>
              {#if admin}<Button variant="ghost" disabled={rangeBusy} onclick={() => disallow(r)}>Remove {r.cidr}</Button>{/if}
            </li>
          {/each}
        </ul>
      {/if}
      {#if admin && ranges}
        <form class="inline" onsubmit={allow}>
          <Input label="Range to allow" mono bind:value={newRange} placeholder="10.0.0.0/16" error={rangeError} autocomplete="off" />
          <Button type="submit" disabled={rangeBusy || !newRange.trim()}>Allow range</Button>
        </form>
      {:else if rangeError}
        <p class="lr-field__error" role="alert">{rangeError}</p>
      {/if}
    </section>

    <section aria-labelledby="disc-scan">
      <h2 id="disc-scan" class="heading-2">Scan</h2>
      <form class="inline" onsubmit={scan}>
        <Input
          label="Range to scan"
          mono
          bind:value={cidr}
          placeholder="10.0.0.0/24"
          autocomplete="off"
          help={check?.ok ? `Scans ${check.count.toLocaleString('en')} ${check.count === 1 ? 'address' : 'addresses'}.` : undefined}
          error={check && !check.ok ? check.reason : undefined}
        />
        <Button type="submit" variant="primary" disabled={starting || !check?.ok || run?.status === 'running'}>Start scan</Button>
      </form>
      <p class="small muted">
        A scan connects to every address in the range on ports 22, 80, 443 and 623/udp, without credentials. Intrusion
        detection may notice it.
      </p>
      {#if scanError}<p class="lr-field__error" role="alert">{scanError}</p>{/if}
    </section>

    {#if current}
      <Schedules workspace={current.id} {admin} ranges={(ranges ?? []).map((r) => r.cidr)} onShowRun={showRun} />
    {/if}

    {#if run && poll}
      <section aria-labelledby="disc-run">
        <h2 id="disc-run" class="heading-2">Run of <span class="mono-small">{run.cidr}</span></h2>
        <progress max={Math.max(run.total, 1)} value={Math.min(run.scanned, run.total)} aria-label="Scan progress"></progress>
        <p class="small" role="status">
          {statusText[run.status]}: {run.scanned} of {run.total} scanned, {run.found} found, {run.skipped} skipped.
        </p>
        {#if run.trigger === 'schedule'}
          <p class="small">
            {#if run.status === 'running'}A scheduled run.
            {:else if run.baseline}A scheduled run: {run.newCount} new and {run.changedCount} changed since the schedule's last
              complete run. A changed fingerprint is a hint, not proof: pins identify devices.
            {:else}A scheduled run with nothing to compare: its schedule's next run marks what is new.{/if}
          </p>
        {/if}
        {#if poll.error}<p class="lr-field__error" role="alert">{poll.error}</p>{/if}
        {#if run.status === 'running'}
          <Button variant="danger" disabled={cancelling} onclick={cancel}>Cancel scan</Button>
        {/if}
        {#if run.rows.length === 0}
          <p class="small muted">{run.status === 'running' ? 'Nothing has answered yet.' : 'Nothing answered.'}</p>
        {:else}
          <Results rows={run.rows} bind:selected />
          {#if run.status !== 'running'}
            <Button variant="primary" disabled={pickedRows.length === 0} onclick={() => (adding = true)}>
              Add {pickedRows.length} selected
            </Button>
          {/if}
        {/if}
      </section>
    {/if}

    <section aria-labelledby="disc-runs">
      <h2 id="disc-runs" class="heading-2">Past runs</h2>
      {#if runsError}
        <p class="lr-field__error" role="alert">{runsError}</p>
      {:else if runs.length === 0}
        <EmptyState icon={pages.discovery.icon} text="No scan has run in this workspace yet.">
          Enter a range under Scan and choose Start scan.
        </EmptyState>
      {:else}
        <table class="lr-hosttable">
          <thead>
            <tr>
              <th scope="col">Range</th>
              <th scope="col">Started</th>
              <th scope="col">Status</th>
              <th scope="col">Found</th>
              <th scope="col">Started by</th>
            </tr>
          </thead>
          <tbody>
            {#each runs as r (r.id)}
              <tr>
                <td>
                  <button type="button" class="lr-btn lr-btn--ghost mono-small" aria-current={poll?.id === r.id ? 'true' : undefined} onclick={() => follow(r)}>
                    {r.cidr}<span class="lr-visually-hidden">: show results</span>
                  </button>
                </td>
                <td>{@render when(r.startedAt)}</td>
                <td>{statusText[r.status]}</td>
                <td>{r.found}</td>
                <td>
                  {#if r.trigger === 'schedule'}Schedule{#if !r.seen && r.newCount + r.changedCount > 0}
                      <Badge status="warn" label="{r.newCount + r.changedCount} new or changed" />{/if}
                  {:else}A user{/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </section>
  {/if}
</main>

{#if adding && current && run && pickedRows.length > 0}
  <AddDialog workspace={current.id} run={run.id} rows={pickedRows} onClose={addClosed} />
{/if}

<style>
  .discovery {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-6);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  .discovery p,
  h2 {
    margin: 0;
  }

  section {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-3);
  }

  .muted {
    color: var(--ink-200);
  }

  .inline {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    gap: var(--space-3);
  }

  .ranges {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .ranges li {
    display: flex;
    align-items: center;
    gap: var(--space-3);
  }

  progress {
    width: 100%;
    max-width: 40rem;
    accent-color: var(--accent);
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
  }
</style>
