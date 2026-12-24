<!--
  Terminal recordings of a workspace (T8.D3): the recordings the caller may
  read (their own, or all of them for admins), and a player with a download
  link. One line says what is recorded now; the policy itself is on the
  Workspace settings page (R0.16). The server decides every permission and
  audits every playback and download.
-->
<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import { pages } from '../pages';
  import NoWorkspace from '../components/NoWorkspace.svelte';
  import { replaceState } from '$app/navigation';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Download from '../save/Download.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { Environment } from '../types';
  import { listWorkspaces, type Workspace } from '../workspace/api';
  import { clockText, parseCast, type Cast } from './cast';
  import {
    downloadHref,
    fetchCast,
    getPolicy,
    listRecordings,
    modeText,
    openRecordingFolder,
    recordingFolder,
    textHref,
    type Folder,
    type Policy,
    type Recording,
  } from './api';
  import { getShell } from '../shell';
  import { teamId } from '../team/team';
  import Player from './Player.svelte';
  import TotpNotice from '../totp/Notice.svelte';

  const api = getApi();
  // A team window never asks where the server keeps its files: the route is refused there.
  const instanceAdmin = (getShell()?.instanceAdmin() ?? false) && !teamId;
  let folder = $state<Folder | null>(null);
  let folderError = $state('');

  async function loadFolder() {
    const res = await recordingFolder(api);
    if (res.ok) folder = res.data;
  }
  if (instanceAdmin) void loadFolder();

  async function openFolder() {
    folderError = '';
    const res = await openRecordingFolder(api);
    if (!res.ok) folderError = errorText(res);
  }

  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let error = $state('');

  let policy = $state<Policy | null>(null);
  let policyError = $state('');
  /** The server refused the policy reads: a folder-scoped member (T10.1) cannot see workspace-wide policy. */
  let policyHidden = $state(false);

  let recordings = $state<Recording[] | null>(null);
  let listError = $state('');

  let playing = $state<{ rec: Recording; cast: Cast } | null>(null);
  let loadingId = $state('');
  let playError = $state('');
  /** Changes on every workspace switch; a late answer for another one is dropped. */
  let gen = 0;

  const admin = $derived(current?.role === 'admin');
  const environments: Environment[] = ['prod', 'staging', 'lab'];
  const envOf = (e: string): Environment | null => (environments.includes(e as Environment) ? (e as Environment) : null);

  const statusText: Record<Recording['status'], string> = {
    recording: 'Recording now',
    complete: 'Complete',
    failed: 'Stopped early (a limit or disk space)',
    incomplete: 'Interrupted by a restart',
  };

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
    const wanted = new URL(location.href).searchParams.get('w');
    const ws = workspaces.find((w) => w.id === wanted) ?? workspaces[0];
    if (ws) await open(ws);
  }

  async function open(ws: Workspace) {
    const at = ++gen;
    current = ws;
    policy = null;
    recordings = null;
    playing = null;
    [policyError, listError, playError] = ['', '', ''];
    policyHidden = false;
    const url = new URL(location.href);
    url.searchParams.set('w', ws.id);
    try {
      if (url.href !== location.href) replaceState(url, {});
    } catch {
      // Before the router starts.
    }
    const [p, list] = await Promise.all([getPolicy(api, ws.id), listRecordings(api, ws.id)]);
    if (at !== gen) return;
    if (p.ok) {
      policy = p.data;
    } else if (p.status === 403) policyHidden = true;
    else policyError = errorText(p);
    if (list.ok) recordings = list.data;
    else listError = errorText(list);
  }

  function pick(event: Event) {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) void open(ws);
  }

  async function play(r: Recording) {
    if (!current || loadingId) return;
    const at = gen;
    loadingId = r.id;
    playError = '';
    playing = null;
    const res = await fetchCast(api, current.id, r.id);
    loadingId = '';
    if (at !== gen) return;
    if (!res.ok) {
      playError = errorText(res);
      return;
    }
    const cast = parseCast(res.data);
    if (!cast) {
      playError = 'The recording is not a terminal recording this app can play.';
      return;
    }
    playing = { rec: r, cast };
  }

  function duration(r: Recording): string {
    if (!r.endedAt) return '—';
    const s = (Date.parse(r.endedAt) - Date.parse(r.startedAt)) / 1000;
    return Number.isFinite(s) ? clockText(s) : '—';
  }

  function size(n: number): string {
    if (n < 1024) return `${n} B`;
    if (n < 1 << 20) return `${(n / 1024).toFixed(1)} KiB`;
    return `${(n / (1 << 20)).toFixed(1)} MiB`;
  }

  function when(iso: string): string {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
  }

  void start();
</script>

<main class="recordings lr-page">
  <PageHeader
    title={pages.recordings.label}
    icon={pages.recordings.icon}
    description="Recorded terminal output of this workspace."
  >
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="rec-workspace">Workspace</label>
        <select id="rec-workspace" class="lr-input" value={current?.id} onchange={pick}>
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
    <p class="lr-field__error" role="alert">{error}</p>
    <Button onclick={start}>Try again</Button>
  {:else if workspaces.length === 0}
    <EmptyState icon={pages.recordings.icon} text="No workspace yet"><NoWorkspace ask /></EmptyState>
  {:else}
    {#if policyError}
      <p class="lr-field__error" role="alert">{policyError}</p>
    {/if}
    <p class="small">
      {#if policyHidden}
        Recording policy applies to the whole workspace and is shown to members with workspace-wide access.
      {:else if policy}
        {modeText[policy.mode]} Recordings are kept for {policy.retentionDays} days.
      {/if}
      {#if current}
        <a href="{pages.workspaceSettings.href}?{new URLSearchParams({ w: current.id })}#recording"
          >{admin ? 'Change what is recorded' : 'See the recording policy'}</a
        >
      {/if}
    </p>

    <section class="card" aria-labelledby="list-title">
      <h2 class="heading-2" id="list-title">{admin ? 'All recordings' : 'Your recordings'}</h2>
      <p class="small muted">
        A recording holds what appears on the screen, not the keys pressed. Anything the screen shows while you type,
        commands for example, is included. Passwords typed at a hidden prompt are not.
      </p>
      <p class="small muted">
        The files are encrypted with the vault's key, so opening them in their folder shows nothing readable. Use the
        downloads.
      </p>
      {#if folder}
        <p class="small">Recordings are stored in <span class="mono-small path">{folder.path}</span></p>
        {#if folder.canOpen}<div><Button onclick={openFolder}>Open folder</Button></div>{/if}
        {#if folderError}<p class="lr-field__error" role="alert">{folderError}</p>{/if}
      {:else}
        <p class="small muted">Recordings are stored encrypted on the server.</p>
      {/if}
      {#if listError}
        <p class="lr-field__error" role="alert">{listError}</p>
      {:else if !recordings}
        <p class="small muted" role="status">Loading recordings…</p>
      {:else if recordings.length === 0}
        <EmptyState icon={pages.recordings.icon} text="No recordings.">
          Open a terminal that the recording policy covers; its recording appears here.
        </EmptyState>
      {:else}
        <table class="lr-hosttable">
          <thead>
            <tr>
              <th scope="col">Started</th>
              <th scope="col">User</th>
              <th scope="col">Host</th>
              <th scope="col">Duration</th>
              <th scope="col">Size</th>
              <th scope="col">Status</th>
              <th scope="col"><span class="lr-visually-hidden">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            {#each recordings as r (r.id)}
              <tr>
                <td>{when(r.startedAt)}</td>
                <td class="mono-small">{r.username}</td>
                <td>{r.hostName} <EnvironmentTag environment={envOf(r.environment)} /></td>
                <td class="mono-small">{duration(r)}</td>
                <td class="mono-small">{size(r.sizeBytes)}</td>
                <td>{statusText[r.status]}</td>
                <td class="actions">
                  {#if r.status !== 'recording' && current}
                    <Button variant="ghost" onclick={() => play(r)} disabled={loadingId !== ''} aria-label="Play recording of {r.hostName} from {when(r.startedAt)}">
                      {loadingId === r.id ? 'Loading…' : 'Play'}
                    </Button>
                    <Download from={downloadHref(current.id, r.id)} name="recording-{r.id}.cast" label="Download recording of {r.hostName} from {when(r.startedAt)}">Download</Download>
                    <Download from={textHref(current.id, r.id)} name="recording-{r.id}.txt" label="Download as text the recording of {r.hostName} from {when(r.startedAt)}">Download as text</Download>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
        <p class="small muted">Download gives a .cast file (asciinema v2), Download as text a .txt file. Both are audited.</p>
      {/if}
      {#if playError}
        <p class="lr-field__error" role="alert">{playError}</p>
      {/if}
    </section>

    {#if playing}
      {@const p = playing}
      <section class="card" aria-labelledby="player-title">
        <h2 class="heading-2" id="player-title">
          {p.rec.hostName} <EnvironmentTag environment={envOf(p.rec.environment)} />
          <span class="small muted">{p.rec.username}, {when(p.rec.startedAt)}</span>
        </h2>
        {#key p.rec.id}
          <Player
            cast={p.cast}
            note={p.rec.status === 'incomplete' ? 'The server restarted during this terminal; the end of the recording is missing.' : ''}
          />
        {/key}
      </section>
    {/if}
  {/if}
</main>

<style>
  .recordings {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  .recordings p {
    margin: 0;
  }

  .card {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .card h2 {
    margin: 0;
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  a {
    color: var(--accent-text);
  }

  .muted {
    color: var(--ink-200);
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
    vertical-align: top;
  }

  .path {
    overflow-wrap: anywhere;
  }

  .actions {
    white-space: nowrap;
  }
</style>
