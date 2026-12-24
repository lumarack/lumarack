<!--
  The fixed reports of a workspace (R0.14). Only those the user's role allows
  are offered; the server checks every call. Metadata only, shown as text with
  control and invisible characters escaped.
-->
<script lang="ts">
  import { replaceState } from '$app/navigation';
  import { errorText, getApi } from '../api';
  import { refusal, utc } from '../audit/api';
  import Button from '../components/Button.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import NoWorkspace from '../components/NoWorkspace.svelte';
  import PageHeader from '../components/PageHeader.svelte';
  import { pages } from '../pages';
  import { escapeControls } from '../runs/text';
  import Download from '../save/Download.svelte';
  import TotpNotice from '../totp/Notice.svelte';
  import type { Environment } from '../types';
  import { listWorkspaces, type Workspace } from '../workspace/api';
  import { csvPath, getReport, reportsFor, type ReportData, type ReportName } from './api';

  const api = getApi();

  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let startError = $state('');
  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let name = $state<ReportName>('hosts-without-login');

  let from = $state('');
  let to = $state('');
  let days = $state('90');
  let formError = $state('');
  /** The parameters of what is on screen; the CSV uses them too. */
  let applied = $state(new URLSearchParams());

  let data = $state<ReportData | null>(null);
  let loading = $state(false);
  let error = $state('');
  /** Changes with every new request; a late answer to an older one is dropped. */
  let gen = 0;

  const offered = $derived(current ? reportsFor(current) : []);
  const info = $derived(offered.find((r) => r.name === name));

  const environments: Environment[] = ['prod', 'staging', 'lab'];
  const envOf = (e: string): Environment | null => (environments.includes(e as Environment) ? (e as Environment) : null);
  const show = (text: string) => escapeControls(text);
  const hostLink = (id: string) => `/?${new URLSearchParams({ w: current?.id ?? '', host: id })}`;
  const credentialsLink = () => `/credentials?${new URLSearchParams({ w: current?.id ?? '' })}`;
  const kinds: Record<string, string> = { ssh: 'SSH', bmc: 'BMC', vnc: 'VNC', rdp: 'Remote Desktop' };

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
    const wanted = new URL(location.href).searchParams.get('w');
    const ws = workspaces.find((w) => w.id === wanted) ?? workspaces[0];
    if (ws) openWorkspace(ws);
  }

  function openWorkspace(ws: Workspace) {
    current = ws;
    const url = new URL(location.href);
    url.searchParams.set('w', ws.id);
    try {
      if (url.href !== location.href) replaceState(url, {});
    } catch {
      // Before the router starts.
    }
    const list = reportsFor(ws);
    openReport(list.some((r) => r.name === name) ? name : list[0].name);
  }

  function openReport(next: ReportName) {
    name = next;
    formError = '';
    void run();
  }

  const pickWorkspace = (event: Event) => {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) openWorkspace(ws);
  };
  const pickReport = (event: Event) => openReport((event.currentTarget as HTMLSelectElement).value as ReportName);

  /** The start of a chosen day in the user's own time, plus days. */
  function dayStart(value: string, plus = 0): Date | null {
    const d = new Date(`${value}T00:00`);
    if (Number.isNaN(d.getTime())) return null;
    d.setDate(d.getDate() + plus);
    return d;
  }

  /** The query of the form, or null with formError set. */
  function params(): URLSearchParams | null {
    const q = new URLSearchParams();
    if (info?.params === 'days') {
      const text = String(days).trim();
      if (!/^\d{1,4}$/.test(text) || Number(text) < 1 || Number(text) > 3650) {
        formError = 'Enter 1 to 3650 days.';
        return null;
      }
      q.set('days', text);
    }
    if (info?.params === 'range') {
      const a = from ? dayStart(from) : null;
      // The last day is included.
      const b = to ? dayStart(to, 1) : null;
      if (a && b && a >= b) {
        formError = '“From” must not be after “To”.';
        return null;
      }
      if (a) q.set('from', a.toISOString());
      if (b) q.set('to', b.toISOString());
    }
    return q;
  }

  async function run() {
    const at = ++gen;
    data = null;
    error = '';
    loading = false;
    const q = params();
    if (!q || !current) return;
    applied = q;
    loading = true;
    const res = await getReport(api, current.id, name, q);
    if (at !== gen) return;
    loading = false;
    if (res.ok) data = res.data;
    else error = refusal(res, 'reports');
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    formError = '';
    void run();
  }

  void start();
</script>

{#snippet hostName(id: string, label: string)}
  {#if label}<a class="mono-small" href={hostLink(id)}>{show(label)}</a>{:else}<span class="mono-small muted">{show(id)} (deleted)</span>{/if}
{/snippet}

<main class="reports lr-page">
  <PageHeader title={pages.reports.label} icon={pages.reports.icon} description="Fixed lists about a workspace: names and times, never a secret.">
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="report-workspace">Workspace</label>
        <select id="report-workspace" class="lr-input" value={current?.id} onchange={pickWorkspace}>
          {#each workspaces as w (w.id)}
            <option value={w.id}>{w.name} ({w.role})</option>
          {/each}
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
  {:else if workspaces.length === 0}
    <EmptyState icon={pages.reports.icon} text="No workspace yet"><NoWorkspace ask /></EmptyState>
  {:else if current && info}
    <form class="lr-formrow" aria-label="Report settings" onsubmit={submit} novalidate>
      <div class="lr-field">
        <label class="lr-field__label" for="report-name">Report</label>
        <select id="report-name" class="lr-input" value={name} onchange={pickReport}>
          {#each offered as r (r.name)}
            <option value={r.name}>{r.label}</option>
          {/each}
        </select>
      </div>
      {#if info.params === 'range'}
        <div class="lr-field">
          <label class="lr-field__label" for="report-from">From</label>
          <input id="report-from" class="lr-input" type="date" bind:value={from} />
        </div>
        <div class="lr-field">
          <label class="lr-field__label" for="report-to">To (included)</label>
          <input id="report-to" class="lr-input" type="date" bind:value={to} />
        </div>
      {:else if info.params === 'days'}
        <div class="lr-field">
          <label class="lr-field__label" for="report-days">{name === 'quiet-hosts' ? 'No connection for (days)' : 'Not changed for (days)'}</label>
          <input id="report-days" class="lr-input" inputmode="numeric" bind:value={days} />
        </div>
      {/if}
      {#if info.params !== 'none'}
        <Button type="submit" variant="primary">Show report</Button>
      {/if}
      {#if formError}<p class="lr-field__error" role="alert">{formError}</p>{/if}
    </form>
    <p class="small muted">
      {info.about}{#if info.params === 'range'}{' '}Without dates, the last 30 days are listed.{/if}
    </p>

    {#if loading}
      <p class="small muted" role="status">Loading the report…</p>
    {:else if error}
      <p class="lr-field__error" role="alert">{error}</p>
      <div><Button onclick={run}>Try again</Button></div>
    {:else if data}
      <div class="download">
        <Download checked from={csvPath(current.id, data.name, applied)} name="lumarack-{data.name}.csv" class="lr-btn lr-btn--secondary">Download CSV</Download>
        <span class="small muted">The download is recorded in the audit log.</span>
      </div>
      {#if data.more}
        <p class="small" role="status">Only the first {data.rows.length.toLocaleString('en-US')} rows are shown. The CSV holds all of them.</p>
      {/if}
      {#if data.rows.length === 0}
        <EmptyState icon={pages.reports.icon} text="Nothing to list." />
      {:else}
        <div class="scroll">
          <table class="lr-hosttable" aria-label={info.label}>
            {#if data.name === 'connections'}
              <thead>
                <tr><th scope="col">Time</th><th scope="col">User</th><th scope="col">Host</th><th scope="col">Connection</th><th scope="col">Address</th></tr>
              </thead>
              <tbody>
                {#each data.rows as r, i (i)}
                  <tr>
                    <td class="mono-small nowrap">{utc(r.time)}</td>
                    <td>{show(r.user.name || r.user.id)}</td>
                    <td>{@render hostName(r.host.id, r.host.name)}</td>
                    <td>{show(r.kind)}</td>
                    <td class="mono-small">{show(r.address) || '—'}</td>
                  </tr>
                {/each}
              </tbody>
            {:else if data.name === 'hosts-without-login'}
              <thead>
                <tr><th scope="col">Host</th><th scope="col">Environment</th><th scope="col">No login for</th></tr>
              </thead>
              <tbody>
                {#each data.rows as r (r.id)}
                  <tr>
                    <td>{@render hostName(r.id, r.name)}</td>
                    <td>{#if envOf(r.environment)}<EnvironmentTag environment={envOf(r.environment)} />{:else}Not set{/if}</td>
                    <td>{r.missing.map((k) => kinds[k] ?? show(k)).join(', ')}</td>
                  </tr>
                {/each}
              </tbody>
            {:else if data.name === 'old-credentials'}
              <thead>
                <tr><th scope="col">Credential</th><th scope="col">Kind</th><th scope="col">Username</th><th scope="col">Last changed</th><th scope="col">Used by</th></tr>
              </thead>
              <tbody>
                {#each data.rows as r (r.id)}
                  <tr>
                    <td><a href={credentialsLink()}>{show(r.name)}</a></td>
                    <td>{kinds[r.kind] ?? show(r.kind)}, {r.secretType === 'private_key' ? 'private key' : 'password'}</td>
                    <td class="mono-small">{show(r.username)}</td>
                    <td class="mono-small nowrap">{r.changedAt ? utc(r.changedAt) : 'Unknown'}</td>
                    <td>
                      {#if r.hosts.length === 0}
                        No host
                      {:else}
                        <ul>
                          {#each r.hosts as h (h.id)}
                            <li>{@render hostName(h.id, h.name)}{#if h.inherited}{' '}<span class="small muted">(inherited)</span>{/if}</li>
                          {/each}
                        </ul>
                        {#if r.hostTotal > r.hosts.length}<p class="small muted">Showing {r.hosts.length} of {r.hostTotal} hosts.</p>{/if}
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            {:else}
              <thead>
                <tr><th scope="col">Host</th><th scope="col">Last connection</th></tr>
              </thead>
              <tbody>
                {#each data.rows as r (r.id)}
                  <tr>
                    <td>{@render hostName(r.id, r.name)}</td>
                    <td class="mono-small">{r.last ? utc(r.last) : 'Never'}</td>
                  </tr>
                {/each}
              </tbody>
            {/if}
          </table>
        </div>
      {/if}
    {/if}
  {/if}
</main>

<style>
  .reports {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  .reports p {
    margin: 0;
  }

  .download {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
  }

  .download :global(a) {
    text-decoration: none;
  }

  .scroll {
    flex: none;
    overflow-x: auto;
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
    vertical-align: top;
    overflow-wrap: anywhere;
  }

  .nowrap {
    white-space: nowrap;
  }

  ul {
    list-style: none;
    margin: 0;
    padding: 0;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
