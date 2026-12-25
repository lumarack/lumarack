<!--
  Runbooks (T10.2c): the workspace's YAML runbooks. Everyone with view reads
  them and members with run_fleet run them (RunbookRun: preview, confirm,
  results). Workspace admins also write them: the editor shows the server's
  line and column errors, attached files, the revisions with a diff, and a
  runbook that changed since this browser last ran it shows who changed it,
  when and what. The server decides every permission.
-->
<script lang="ts">
  import { teamId } from '../team/team';
  import PageHeader from '../components/PageHeader.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import { pages } from '../pages';
  import Plus from '@lucide/svelte/icons/plus';
  import Sparkles from '@lucide/svelte/icons/sparkles';
  import { tick } from 'svelte';
  import { goto } from '$app/navigation';
  import { assistantEnabled } from '../assistant/api';
  import AssistantDialog from '../assistant/AssistantDialog.svelte';
  import SetupHint from '../assistant/SetupHint.svelte';
  import { getShell } from '../shell';
  import NoWorkspace from '../components/NoWorkspace.svelte';
  import { replaceState } from '$app/navigation';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import { escapeControls, hiddenChars } from '../runs/text';
  import { relativeTime } from '../time';
  import { listWorkspaces, type Workspace } from '../workspace/api';
  import {
    createRunbook,
    deleteFile,
    deleteRunbook,
    getRunbook,
    listRevisions,
    listRunbooks,
    maxBodyBytes,
    putFile,
    saveError,
    updateRunbook,
    type Revision,
    type Runbook,
    type Summary,
  } from './api';
  import { diffLines } from './diff';
  import RunbookRun from './RunbookRun.svelte';
  import { takeAgain, takeRunbookDraft, type Again } from '../macros/handoff';
  import TotpNotice from '../totp/Notice.svelte';

  const api = getApi();
  const shell = getShell();
  const desktop = shell?.desktop?.() ?? false;
  const template = `name: my-runbook
description: What it does
strategy:
  batch_size: 5
  max_fail_percent: 0
steps:
  - name: Check uptime
    run: uptime
`;

  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let error = $state('');
  let runbooks = $state<Summary[]>([]);
  let opened = $state<Runbook | null>(null);
  let creating = $state(false);
  let body = $state('');
  let saving = $state(false);
  let saveMessage = $state('');
  let notice = $state('');
  let revisions = $state<Revision[] | null>(null);
  let diffFrom = $state<Revision | null>(null);
  let confirmDelete = $state(false);
  let gen = 0;
  /** A stopped schedule of a runbook, to be confirmed again (R0.17). */
  let again = $state<Again | null>(null);

  const admin = $derived(!!current && current.role === 'admin' && !current.limited);

  /** Whether the assistant of the open workspace is on; null while unknown. */
  let assistant = $state<boolean | null>(null);
  // As on the Hosts page: while it is off, only who can set it up is told.
  const canSetUp = $derived(!teamId && (desktop || (shell?.instanceAdmin() ?? false)));
  const offerAssistant = $derived(admin && (assistant === true || (assistant === false && canSetUp)));
  let hinting = $state(false);
  /** The workspace the open assistant panel asks in. */
  let asking = $state<string | null>(null);

  async function readAssistant(ws: string) {
    const on = await assistantEnabled(api, ws);
    if (current?.id === ws) assistant = on;
  }

  /** The assistant's draft (R0.12): filled into the editor, saved only by the user. */
  function useDraft(draft: string) {
    begin();
    body = draft;
    saveMessage = 'This draft came from the assistant. Read every step before you create the runbook.';
  }

  async function takeAnswer(draft: string) {
    asking = null;
    useDraft(draft);
    // The panel gives the focus back before the editor takes it.
    await tick();
    document.getElementById('rb-body')?.focus();
  }
  const dirty = $derived(creating ? body !== '' : !!opened && body !== opened.body);
  const hidden = $derived(hiddenChars(body));
  const bytes = $derived(new TextEncoder().encode(body).length);
  const diff = $derived(diffFrom && opened ? diffLines(diffFrom.body, opened.body) : []);

  // A server chooses its IDs, so a team window's keys carry which server.
  const seenKey = (ws: string, id: string) => `lumarack.runbook.ran.${teamId ? `${teamId}.` : ''}${ws}.${id}`;
  function lastRan(ws: string, id: string): number | null {
    try {
      const n = Number(localStorage.getItem(seenKey(ws, id)));
      return Number.isInteger(n) && n > 0 ? n : null;
    } catch {
      return null;
    }
  }
  /** Revision this browser last ran; read again when a runbook opens or a run starts. */
  let ranRevision = $state<number | null>(null);

  async function start() {
    const res = await listWorkspaces(api);
    if (!res.ok) {
      error = errorText(res);
      phase = 'failed';
      return;
    }
    workspaces = res.data;
    phase = 'ready';
    const q = new URL(location.href).searchParams;
    const ws = workspaces.find((w) => w.id === q.get('w')) ?? workspaces[0];
    if (!ws) return;
    again = takeAgain(ws.id);
    await open(ws, q.get('runbook'));
    // A draft handed over by the assistant on the Hosts page.
    const draft = takeRunbookDraft(ws.id);
    if (draft !== null && current?.id === ws.id && ws.role === 'admin' && !ws.limited) useDraft(draft);
  }

  async function open(ws: Workspace, id: string | null = null) {
    const at = ++gen;
    current = ws;
    opened = null;
    creating = false;
    runbooks = [];
    error = '';
    assistant = null;
    asking = null;
    if (ws.role === 'admin' && !ws.limited) void readAssistant(ws.id);
    const res = await listRunbooks(api, ws.id);
    if (at !== gen) return;
    if (res.ok) runbooks = res.data;
    else error = errorText(res);
    if (id) await show(id);
  }

  function writeURL(id: string | null) {
    if (!current) return;
    const url = new URL(location.href);
    url.search = '';
    url.searchParams.set('w', current.id);
    if (id) url.searchParams.set('runbook', id);
    try {
      replaceState(url, {});
    } catch {
      // Before the router starts.
    }
  }

  async function show(id: string) {
    if (!current) return;
    const at = gen;
    notice = saveMessage = '';
    revisions = null;
    diffFrom = null;
    confirmDelete = false;
    creating = false;
    const res = await getRunbook(api, current.id, id);
    if (at !== gen) return;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    error = '';
    adopt(res.data);
    writeURL(id);
  }

  function adopt(rb: Runbook) {
    opened = rb;
    body = rb.body;
    ranRevision = current ? lastRan(current.id, rb.id) : null;
  }

  async function refreshList() {
    if (!current) return;
    const res = await listRunbooks(api, current.id);
    if (res.ok) runbooks = res.data;
  }

  async function save() {
    if (!current || saving) return;
    saving = true;
    saveMessage = '';
    const res = creating
      ? await createRunbook(api, current.id, body)
      : opened
        ? await updateRunbook(api, current.id, opened.id, opened.revision, body)
        : null;
    saving = false;
    if (!res) return;
    if (!res.ok) {
      saveMessage = saveError(res);
      return;
    }
    creating = false;
    revisions = null;
    diffFrom = null;
    adopt(res.data);
    writeURL(res.data.id);
    saveMessage = `Saved as revision ${res.data.revision}.`;
    await refreshList();
  }

  async function upload(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file || !current || !opened) return;
    const res = await putFile(api, current.id, opened.id, opened.revision, file);
    if (!res.ok) saveMessage = saveError(res);
    else {
      adopt({ ...res.data, body: dirty ? opened.body : res.data.body });
      revisions = null;
      saveMessage = `Attached ${file.name}; the runbook is now revision ${res.data.revision}.`;
      await refreshList();
    }
  }

  async function removeFile(name: string) {
    if (!current || !opened) return;
    const res = await deleteFile(api, current.id, opened.id, opened.revision, name);
    if (!res.ok) saveMessage = saveError(res);
    else {
      adopt(res.data);
      revisions = null;
      saveMessage = `Removed ${name}; the runbook is now revision ${res.data.revision}.`;
      await refreshList();
    }
  }

  async function remove() {
    if (!current || !opened) return;
    const res = await deleteRunbook(api, current.id, opened.id);
    if (!res.ok) {
      saveMessage = errorText(res);
      return;
    }
    opened = null;
    confirmDelete = false;
    writeURL(null);
    await refreshList();
  }

  async function showRevisions() {
    if (!current || !opened) return;
    const res = await listRevisions(api, current.id, opened.id);
    if (res.ok) revisions = res.data;
    else notice = errorText(res);
  }

  /** The change flag: what changed since this browser last ran the runbook. */
  async function showChanges() {
    await showRevisions();
    diffFrom = revisions?.find((r) => r.revision === ranRevision) ?? null;
    if (revisions && !diffFrom) notice = 'That revision is no longer kept, so there is no diff to show.';
  }

  function started(revision: number) {
    if (!current || !opened) return;
    try {
      localStorage.setItem(seenKey(current.id, opened.id), String(revision));
    } catch {
      // Private mode: the change flag stays off.
    }
    ranRevision = revision;
  }

  function pick(event: Event) {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) void open(ws);
  }

  function begin() {
    creating = true;
    opened = null;
    body = template;
    saveMessage = '';
    revisions = null;
  }

  void start();
</script>

<main class="runbooks lr-page">
  <PageHeader
    title={pages.runbooks.label}
    icon={pages.runbooks.icon}
    description="Repeatable YAML procedures that run on the hosts they name."
  >
    {#if workspaces.length > 0}
      <div class="lr-field">
        <label class="lr-field__label" for="rb-workspace">Workspace</label>
        <select id="rb-workspace" class="lr-input" value={current?.id} onchange={pick}>
          {#each workspaces as w (w.id)}<option value={w.id}>{w.name} ({w.role})</option>{/each}
        </select>
      </div>
    {/if}
    {#snippet action()}
      {#if admin}
        <Button variant={opened || creating ? 'secondary' : 'primary'} onclick={begin}>{#snippet icon()}<Plus />{/snippet}New runbook</Button>
      {/if}
      {#if offerAssistant}
        <Button onclick={() => (assistant ? (asking = current!.id) : (hinting = true))}>{#snippet icon()}<Sparkles />{/snippet}Create with AI</Button>
      {/if}
    {/snippet}
  </PageHeader>

  <TotpNotice workspace={current?.id} />

  {#if phase === 'loading'}
    <p class="small muted" role="status">Loading workspaces…</p>
  {:else if phase === 'failed'}
    <p class="lr-field__error" role="alert">{error}</p>
    <Button onclick={start}>Try again</Button>
  {:else if !current}
    <EmptyState icon={pages.runbooks.icon} text="No workspace yet"><NoWorkspace /></EmptyState>
  {:else}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <section aria-labelledby="rb-list">
      <h2 id="rb-list" class="heading-2">Runbooks in {current.name}</h2>
      {#if runbooks.length === 0}
        <EmptyState icon={pages.runbooks.icon} text="No runbooks here yet.">
          {admin ? 'Choose New runbook to write the first one.' : 'A workspace admin writes them.'}
        </EmptyState>
      {:else}
        <table class="lr-hosttable">
          <thead>
            <tr><th scope="col">Name</th><th scope="col">Steps</th><th scope="col">Revision</th><th scope="col">Changed</th><th scope="col"><span class="lr-visually-hidden">Open</span></th></tr>
          </thead>
          <tbody>
            {#each runbooks as r (r.id)}
              <tr>
                <td>
                  <span class="mono-small">{r.name}</span>
                  {#if r.description}<span class="small muted">{r.description}</span>{/if}
                  {#if r.missing > 0}<span class="small warn">{r.missing} attached {r.missing === 1 ? 'file is' : 'files are'} missing</span>{/if}
                </td>
                <td>{r.steps}</td>
                <td>{r.revision}</td>
                <td class="small">{r.updatedByName} <time datetime={r.updatedAt}>{relativeTime(new Date(r.updatedAt))}</time></td>
                <td><Button variant="ghost" onclick={() => show(r.id)}>Open <span class="lr-visually-hidden">{r.name}</span></Button></td>
              </tr>
            {/each}
          </tbody>
        </table>
      {/if}
    </section>

    {#if opened || creating}
      <section aria-labelledby="rb-open">
        <h2 id="rb-open" class="heading-2">{creating ? 'New runbook' : `${opened?.name}, revision ${opened?.revision}`}</h2>
        {#if opened}
          <p class="small muted">Last changed by {opened.updatedByName} <time datetime={opened.updatedAt}>{relativeTime(new Date(opened.updatedAt))}</time>.</p>
          {#if ranRevision !== null && ranRevision !== opened.revision}
            <p class="small flag" role="status">
              This runbook changed since you last ran it (you ran revision {ranRevision}).
              {#if admin}<Button variant="ghost" onclick={showChanges}>Show the changes</Button>{/if}
            </p>
          {/if}
          {#if opened.missing.length > 0}
            <p class="lr-field__error" role="alert">Files the runbook copies are not attached: {opened.missing.join(', ')}. It cannot run until they are.</p>
          {/if}
        {/if}

        {#if admin}
          <div class="lr-field editor">
            <label class="lr-field__label" for="rb-body">Runbook YAML</label>
            <textarea id="rb-body" class="lr-input lr-input--mono" rows="18" spellcheck="false" autocomplete="off" autocapitalize="off" aria-describedby="rb-help" bind:value={body}></textarea>
            <p id="rb-help" class="lr-field__help" class:lr-field__error={bytes > maxBodyBytes}>
              {bytes.toLocaleString('en')} of {maxBodyBytes.toLocaleString('en')} bytes. Runbooks and their files are stored in plaintext, read
              by every member with view access and audited by hash: never put passwords or keys in them. Step text is visible to
              folder-scoped members, who do not see the targets block. Hosts need a POSIX login shell and, for sudo steps, passwordless
              sudo for the connecting user. Saving never runs anything.
            </p>
            {#if hidden.length > 0}
              <p class="lr-field__error" role="alert">The text holds hidden or control characters the editor does not show: {hidden.join(' ')}. The server refuses most of them.</p>
            {/if}
          </div>
          <div class="actions">
            <Button variant="primary" disabled={saving || !dirty || bytes > maxBodyBytes} onclick={save}>{creating ? 'Create runbook' : 'Save new revision'}</Button>
            {#if opened}
              <Button onclick={showRevisions}>Revisions</Button>
              <Button variant="danger" onclick={() => (confirmDelete = true)}>Delete…</Button>
            {/if}
          </div>
          {#if confirmDelete && opened}
            <p class="small" role="alert">
              Delete {opened.name} and all its revisions? This cannot be undone.
              <Button variant="danger" onclick={remove}>Delete {opened.name}</Button>
              <Button variant="ghost" onclick={() => (confirmDelete = false)}>Keep it</Button>
            </p>
          {/if}
        {:else if opened}
          <p class="small muted">{opened.spec.description}</p>
          <ol class="steps">
            {#each opened.spec.steps as s, i (i)}
              <li><span class="strong">{escapeControls(s.name)}</span>{s.sudo ? ' (sudo)' : ''}{s.copy ? `, copies ${escapeControls(s.copy.file)}` : ''}</li>
            {/each}
          </ol>
        {/if}
        {#if saveMessage}<p class="small" role="status">{saveMessage}</p>{/if}
        {#if notice}<p class="small" role="status">{notice}</p>{/if}

        {#if opened && admin}
          <div aria-labelledby="rb-files" role="group" class="files">
            <h3 id="rb-files" class="body strong">Attached files</h3>
            {#if opened.files.length === 0}
              <p class="small muted">None. A copy step sends one of these files.</p>
            {:else}
              <ul>
                {#each opened.files as f (f.name)}
                  <li>
                    <span class="mono-small">{f.name}</span> <span class="small muted">{f.size.toLocaleString('en')} bytes, sha256 {f.sha256.slice(0, 12)}</span>
                    <Button variant="ghost" onclick={() => removeFile(f.name)}>Remove <span class="lr-visually-hidden">{f.name}</span></Button>
                  </li>
                {/each}
              </ul>
            {/if}
            <div class="lr-field">
              <label class="lr-field__label" for="rb-file">Attach a file (at most 1 MiB; its name is the file name)</label>
              <input id="rb-file" class="lr-input" type="file" onchange={upload} />
            </div>
            <p class="small muted">Attaching or removing a file makes a new revision. Save your text first: it is kept as typed.</p>
          </div>
        {/if}

        {#if revisions}
          <div class="revisions" role="group" aria-labelledby="rb-revs">
            <h3 id="rb-revs" class="body strong">Revisions</h3>
            <ul>
              {#each revisions as v (v.revision)}
                <li>
                  Revision {v.revision}, {v.updatedByName} <time datetime={v.updatedAt}>{relativeTime(new Date(v.updatedAt))}</time>
                  {#if opened && v.revision !== opened.revision}
                    <Button variant="ghost" onclick={() => (diffFrom = v)}>Compare with current <span class="lr-visually-hidden">revision {v.revision}</span></Button>
                    <Button variant="ghost" onclick={() => (body = v.body)}>Load into the editor <span class="lr-visually-hidden">revision {v.revision}</span></Button>
                  {/if}
                </li>
              {/each}
            </ul>
          </div>
        {/if}
        {#if diffFrom && opened}
          <div role="group" aria-label="Changes from revision {diffFrom.revision} to {opened.revision}" class="diff">
            <h3 class="body strong">Revision {diffFrom.revision} to {opened.revision}</h3>
            {#if diffFrom.manifestSha256 !== opened.manifestSha256 && diffFrom.body === opened.body}
              <p class="small">Only the attached files changed.</p>
            {/if}
            <pre class="mono-small">{#each diff as l, i (i)}<span class="line {l.kind}">{l.kind === 'add' ? '+ ' : l.kind === 'del' ? '- ' : '  '}{escapeControls(l.text)}</span>{/each}</pre>
          </div>
        {/if}

        {#if opened && !creating}
          {#if current.runFleet}
            {#key `${opened.id}:${opened.revision}`}
              <RunbookRun workspace={current.id} runbook={opened} onStarted={started} {admin} again={again?.runbookId === opened.id ? again : null} />
            {/key}
          {:else}
            <p class="small muted">Running a runbook needs the admin role or a grant from a workspace admin.</p>
          {/if}
        {/if}
      </section>
    {/if}
  {/if}
</main>

{#if hinting}
  <SetupHint
    onClose={() => (hinting = false)}
    onSettings={() => {
      hinting = false;
      void goto('/settings#assistant');
    }}
  />
{/if}

{#if asking}
  <AssistantDialog workspace={asking} hosts={[]} initialKind="runbook" onClose={() => (asking = null)} onRunbook={(yaml) => void takeAnswer(yaml)} />
{/if}

<style>
  .runbooks {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-6);
    padding: var(--space-6);
    background: var(--bg-000);
  }

  section {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-3);
    min-width: 0;
  }

  h2,
  h3,
  p {
    margin: 0;
  }

  .muted {
    color: var(--ink-200);
  }

  .strong {
    font-weight: 600;
  }

  .warn {
    color: var(--status-warn);
  }

  .flag {
    padding: var(--space-3);
    border: 1px solid var(--status-warn);
    border-radius: var(--radius-sm);
  }

  .editor {
    align-self: stretch;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-3);
  }

  .files,
  .revisions,
  .diff {
    align-self: stretch;
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  ul,
  ol {
    margin: 0;
    padding-left: var(--space-5);
  }

  .diff pre {
    margin: 0;
    padding: var(--space-3);
    max-height: 24rem;
    overflow: auto;
    background: var(--bg-100);
    border-radius: var(--radius-sm);
  }

  .line {
    display: block;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .add {
    color: var(--status-ok);
  }

  .del {
    color: var(--status-crit);
  }

  td {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
  }
</style>
