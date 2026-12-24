<!--
  A host's files over SFTP (T3.3b), two-sided since R0.11: the pane's host on
  one side and, chosen by the user, another host or (desktop only) a folder
  of this computer on the other. Nothing connects until the user picks it.
  Copies between the sides are jobs of the app or server; uploads from the
  browser are queued here. A write to a prod host asks first, and nothing is
  replaced unless the user chose so. Each side shows its environment.
-->
<script lang="ts">
  import { getChangeLogin } from '../credentials/change-login';
  import Columns2 from '@lucide/svelte/icons/columns-2';
  import FolderOpen from '@lucide/svelte/icons/folder-open';
  import PanelRight from '@lucide/svelte/icons/panel-right';
  import Rows2 from '@lucide/svelte/icons/rows-2';
  import Server from '@lucide/svelte/icons/server';
  import X from '@lucide/svelte/icons/x';
  import { onDestroy, onMount, tick, untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { getShell } from '../shell';
  import type { Environment } from '../types';
  import { resolvedSettings } from '../workspace/api';
  import FileEditDialog from './FileEditDialog.svelte';
  import FileQueue from './FileQueue.svelte';
  import FileSide from './FileSide.svelte';
  import HostChooser from './HostChooser.svelte';
  import OwnTabButtons, { type OwnTab } from './OwnTabButtons.svelte';
  import { chooseFolder, forgetFolder, maxNames, openFolders, type Conflict, type LocalFolder, type Row } from './files';
  import { Jobs } from './file-jobs.svelte';
  import { Side, type HostRef } from './file-side.svelte';
  import { Uploads, type Picked } from './file-uploads.svelte';
  import type { HostOption, PaneHosts } from './pane-hosts';
  import type { Edge, Pane } from './tabs.svelte';

  interface Props {
    pane: Pane;
    visible: boolean;
    /** The focused pane of a split tab: marked, and it takes the keyboard. */
    focused?: boolean;
    /** Opens a terminal on the same host beside this pane; absent at the pane limit. */
    onSplit?: (edge: Edge) => void;
    /** Closes this pane; absent when it is the tab's only pane. */
    onClose?: () => void;
    /** Move to own tab and Unsplit all; absent where they do not apply. */
    ownTab?: OwnTab;
    onShowHostKey: () => void;
    /** Connect on a pane from a saved layout (T9.2d), which lists nothing until then. */
    onReconnect?: () => void;
    /** The workspace's hosts for the second side; absent in pop-out windows. */
    hosts?: PaneHosts;
  }

  let { pane, visible, focused = false, onSplit, onClose, ownTab, onShowHostKey, onReconnect, hosts }: Props = $props();
  const changeLogin = getChangeLogin();

  const api = getApi();
  const desktop = getShell()?.desktop?.() ?? false;
  const env = $derived(pane.environment ?? 'none');

  const own = untrack(
    () =>
      new Side(api, {
        kind: 'host',
        workspace: pane.workspace,
        hostId: pane.hostId,
        endpointId: pane.endpointId,
        hostName: pane.hostName,
        environment: pane.environment,
        endpoint: pane.endpoint,
      }),
  );
  let other = $state<Side | null>(null);
  let width = $state(0);
  function measure(el: HTMLElement) {
    if (typeof ResizeObserver !== 'function') return;
    const watch = new ResizeObserver(() => (width = el.clientWidth));
    watch.observe?.(el);
    return () => watch.disconnect?.();
  }
  /** The user's choice; until then a wide pane shows two sides and a narrow one one. */
  let wanted = $state<boolean | null>(null);
  const two = $derived(wanted ?? width >= 720);

  /** Host names by ID, for the queue. */
  const names = untrack(() => new Map([[pane.hostId, pane.hostName]]));
  const hostName = (id: string) => names.get(id) ?? 'another host';

  // Questions, one at a time.
  interface Question {
    title: string;
    body: string;
    list: string[];
    answers: { value: string; label: string; variant?: 'primary' | 'danger' }[];
    resolve: (value: string | null) => void;
  }
  let question = $state<Question | null>(null);
  let asking: Promise<unknown> = Promise.resolve();
  let destroyed = false;

  function ask(q: Omit<Question, 'resolve'>): Promise<string | null> {
    const next = asking.then(() =>
      destroyed ? null : new Promise<string | null>((resolve) => (question = { ...q, resolve })),
    );
    asking = next;
    return next;
  }

  function answer(value: string | null) {
    const q = question;
    question = null;
    q?.resolve(value);
  }

  async function askConflict(where: string, found: string[]): Promise<Conflict | null> {
    const one = found.length === 1;
    const a = await ask({
      title: one ? `${found[0]} exists already` : `${found.length} names exist already`,
      body: `In ${where}. Choose what happens to files that are there already. Folders are merged.`,
      list: one ? [] : found,
      answers: [
        { value: 'skip', label: 'Skip' },
        { value: 'keep_both', label: 'Keep both' },
        { value: 'overwrite', label: 'Overwrite', variant: 'danger' },
      ],
    });
    return a as Conflict | null;
  }

  /**
   * The host's environment as the server resolves it now: the one shown may
   * be stale (the host may have become prod since). Unknown counts as prod.
   */
  async function freshProd(ref: HostRef): Promise<boolean> {
    let res;
    try {
      res = await resolvedSettings(api, ref.workspace, { host: ref.hostId });
    } catch {
      return true;
    }
    if (!res.ok) return true;
    ref.environment = (res.data.environment.value as Environment | null) ?? null;
    if (ref.hostId === pane.hostId) pane.environment = ref.environment;
    return ref.environment === 'prod';
  }

  /** Asks before writing to a prod host. */
  async function mayWrite(ref: HostRef, verb: string, body: string, list: string[]): Promise<boolean> {
    if (!(await freshProd(ref))) return !destroyed;
    const a = await ask({
      title: `${verb} to prod host ${ref.hostName}?`,
      body: `${body} on ${ref.hostName}, a production host.`,
      list,
      answers: [{ value: 'yes', label: verb, variant: 'danger' }],
    });
    return a === 'yes';
  }

  const uploads = new Uploads(api, {
    choose: (name, host, dir) => askConflict(`${dir} on ${host.hostName}`, [name]),
    idle: () => reload(),
  });
  const jobs = untrack(() => new Jobs(api, pane.workspace, () => reload()));

  function reload() {
    for (const s of [own, other]) if (s?.listed) void s.reload();
  }

  /** Uploads what was picked or dropped into the side's directory as it is now. */
  async function upload(side: Side, all: Picked[]) {
    if (side.ref.kind !== 'host' || !side.ready) return;
    const picked = uploads.fitting(all);
    if (picked.length === 0) return;
    const ref = side.ref;
    const dir = side.path;
    const tops = [...new Set(picked.map((p) => p.path[0]))];
    const single = picked.length === 1 && picked[0].file && picked[0].path.length === 1;
    const body = single ? `${tops[0]} will be written to ${side.join(tops[0])}` : `${tops.length} items will be written into ${dir}`;
    if (!(await mayWrite(ref, 'Upload', body, single ? [] : tops.slice(0, 10)))) return;
    const there = new Set(side.rows.map((r) => r.name));
    const found = side.path === dir ? tops.filter((n) => there.has(n)) : [];
    let policy: Conflict | null = null;
    if (found.length > 0) {
      policy = await askConflict(`${dir} on ${ref.hostName}`, found);
      if (policy === null) return;
    }
    if (!destroyed) uploads.add(ref, dir, picked, policy);
  }

  async function retryUpload(id: number) {
    const ref = uploads.host(id);
    const item = uploads.items.find((i) => i.id === id);
    if (ref && item && (await mayWrite(ref, 'Upload', `${item.label} will be written`, []))) uploads.retry(id);
  }

  // A copy asks again too: the host may be prod by now.
  async function retryJob(id: string) {
    const ref = jobs.writes(id);
    const body = jobs.asked(id);
    if (ref && body) {
      const what = body.names.length === 1 ? body.names[0] : `${body.names.length} items`;
      if (!(await mayWrite(ref, 'Copy', `${what} will be copied`, []))) return;
    }
    await jobs.retry(id);
  }

  const picked = (files: FileList | File[]): Picked[] =>
    Array.from(files, (file) => ({ path: file.webkitRelativePath ? file.webkitRelativePath.split('/') : [file.name], file }));

  // Dropped folders are read entry by entry, bounded as a copy is.
  const maxDropped = 10_000;

  async function walk(entry: FileSystemEntry, path: string[], out: Picked[]): Promise<void> {
    if (out.length >= maxDropped || path.length > 32) throw new Error('too many');
    if (entry.isFile) {
      const file = await new Promise<File>((ok, no) => (entry as FileSystemFileEntry).file(ok, no));
      out.push({ path, file });
      return;
    }
    const reader = (entry as FileSystemDirectoryEntry).createReader();
    let any = false;
    for (;;) {
      const batch = await new Promise<FileSystemEntry[]>((ok, no) => reader.readEntries(ok, no));
      if (batch.length === 0) break;
      any = true;
      for (const child of batch) await walk(child, [...path, child.name], out);
    }
    if (!any) out.push({ path, file: null });
  }

  async function uploadDropped(side: Side, data: DataTransfer) {
    // The entries are only there while the drop event runs.
    const entries = Array.from(data.items ?? [], (i) => i.webkitGetAsEntry?.() ?? null);
    const files = Array.from(data.files ?? []);
    if (!entries.some((e) => e?.isDirectory)) return upload(side, picked(files));
    const out: Picked[] = [];
    try {
      for (const e of entries) if (e) await walk(e, [e.name], out);
    } catch {
      uploads.notice = 'The dropped folders could not be read, or hold too much for one upload. Nothing was uploaded.';
      return;
    }
    await upload(side, out);
  }

  /** Copies rows of one side into the other side's directory. */
  async function copy(from: Side, rows: Row[]) {
    const to = from === own ? other : own;
    if (!to || !from.ready || !to.ready || rows.length === 0) return;
    if (rows.length > maxNames) {
      from.notice = `One copy takes at most ${maxNames} items. Copy the folder that holds them instead.`;
      return;
    }
    const list = rows.map((r) => r.name);
    const fromDir = from.path;
    const toDir = to.path;
    const where = to.ref.kind === 'host' ? `${toDir} on ${to.ref.hostName}` : `${to.where} on this computer`;
    if (to.ref.kind === 'host') {
      const body = `${list.length === 1 ? list[0] : `${list.length} items`} will be copied into ${toDir}`;
      if (!(await mayWrite(to.ref, 'Copy', body, list.length === 1 ? [] : list.slice(0, 10)))) return;
    }
    // Ask by what is there now.
    await to.reload();
    if (!to.ready || to.path !== toDir || destroyed) return;
    // This computer's names may not differ by case alone.
    const key = (n: string) => (to.ref.kind === 'folder' ? n.toLocaleLowerCase() : n);
    const there = new Set(to.rows.map((r) => key(r.name)));
    const found = list.filter((n) => there.has(key(n)));
    // Without a clash nothing is replaced, whatever appears meanwhile.
    let conflict: Conflict = 'skip';
    if (found.length > 0 || to.truncated) {
      const chosen = await askConflict(where, found.length > 0 ? found : list);
      if (!chosen || destroyed) return;
      conflict = chosen;
    }
    const receive = from !== own;
    const peer = other!.ref;
    const peerDir = receive ? fromDir : toDir;
    const why = await jobs.start(own.ref as HostRef, {
      dir: receive ? toDir : fromDir,
      names: list,
      peer: peer.kind === 'host' ? { host: peer.hostId, endpoint: peer.endpointId, dir: peerDir } : { folder: peer.id, dir: peerDir },
      receive,
      conflict,
    }, to.ref.kind === 'host' ? to.ref : null);
    from.notice = why;
  }

  // Drag and drop: rows of the other side, or files of the computer.
  let dragged: { from: Side; rows: Row[] } | null = null;
  let over = $state<Side | null>(null);
  const hasFiles = (e: DragEvent) => Array.from(e.dataTransfer?.types ?? []).includes('Files');

  function takes(side: Side, e: DragEvent) {
    if (dragged) return dragged.from !== side && side.ready;
    return hasFiles(e) && side.ref.kind === 'host' && side.ready;
  }

  function dragOver(side: Side, e: DragEvent) {
    e.stopPropagation();
    // Files are never left to the browser, which would open them in place of the app.
    if (!takes(side, e)) {
      if (hasFiles(e)) {
        e.preventDefault();
        if (e.dataTransfer) e.dataTransfer.dropEffect = 'none';
      }
      return;
    }
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
    over = side;
  }

  function dragLeave(e: DragEvent) {
    if (!(e.currentTarget as HTMLElement).contains(e.relatedTarget as Node | null)) over = null;
  }

  function drop(side: Side, e: DragEvent) {
    e.stopPropagation();
    over = null;
    const rows = dragged;
    dragged = null;
    if (rows) {
      e.preventDefault();
      if (rows.from !== side) void copy(rows.from, rows.rows);
      return;
    }
    if (!hasFiles(e)) return;
    e.preventDefault();
    if (side.ref.kind === 'host' && side.ready) void uploadDropped(side, e.dataTransfer!);
  }

  // The second side.
  let choosing = $state<{ hosts: HostOption[]; complete: boolean; chosen: string[]; error: string } | null>(null);
  let folders = $state<LocalFolder[]>([]);
  let otherError = $state('');

  async function pickHost() {
    if (!hosts) return;
    choosing = { hosts: [], complete: true, chosen: [], error: '' };
    const got = await hosts.load();
    if (choosing) Object.assign(choosing, got);
  }

  async function openHost() {
    const id = choosing?.chosen[0];
    if (!hosts || !id) return;
    const got = await hosts.target(id);
    if (!choosing || destroyed) return;
    if (typeof got === 'string') return void (choosing.error = got);
    if (got.workspace !== pane.workspace) return void (choosing.error = "Switch to this pane's workspace to choose a host.");
    choosing = null;
    names.set(got.hostId, got.hostName);
    other = new Side(api, { kind: 'host', ...got });
    void other.load('');
  }

  function useFolder(f: LocalFolder) {
    other = new Side(api, { kind: 'folder', ...f });
    void other.load('');
  }

  async function loadFolders() {
    const res = await openFolders(api);
    if (res.ok) folders = res.data;
    else otherError = errorText(res);
  }

  async function openFolder() {
    otherError = '';
    const res = await chooseFolder(api);
    if (destroyed) return;
    if (!res.ok) otherError = errorText(res);
    else if (res.data) useFolder(res.data);
  }

  async function forget(f: LocalFolder) {
    const res = await forgetFolder(api, f.id);
    if (!res.ok) otherError = errorText(res);
    await loadFolders();
  }

  $effect(() => {
    if (desktop && two && !other && !pane.disconnected) untrack(() => void loadFolders());
  });

  let editing = $state<{ side: Side; host: HostRef; dir: string; name: string } | null>(null);
  async function edit(side: Side, name: string) {
    if (side.ref.kind !== 'host') return;
    const dir = side.path;
    await freshProd(side.ref);
    editing = { side, host: side.ref, dir, name };
  }

  let pathField = $state<HTMLInputElement>();

  onMount(() => {
    // A pane that waits for Connect opens no SFTP connection (T9.2d).
    if (pane.disconnected) return;
    void own.load(untrack(() => pane.startPath ?? ''));
    void jobs.refresh();
  });

  // Closing the pane stops its uploads and drops the rest; copies run on.
  onDestroy(() => {
    destroyed = true;
    uploads.destroy();
    jobs.destroy();
    answer(null);
  });

  // A tab that comes to the front gives its focused pane (or its only one) the keyboard.
  $effect(() => {
    if (!visible || !(focused || !onClose)) return;
    void tick().then(() => pathField?.focus());
  });
</script>

<section
  class="pane"
  class:hidden={!visible}
  aria-label="Files on {pane.hostName}"
  {@attach measure}
  ondragover={(e) => dragOver(own, e)}
  ondragleave={dragLeave}
  ondrop={(e) => drop(own, e)}
>
  <header class="head edge-{env}" class:focused>
    <FolderOpen size={16} aria-hidden="true" />
    <span class="label name">{pane.hostName}</span>
    <EnvironmentTag environment={pane.environment} />
    <span class="mono-small muted">{pane.endpoint}</span>
    <span class="state"></span>
    {#if !pane.disconnected}
      <button type="button" class="act" aria-label="Second side" aria-pressed={two} title={two ? 'Hide the second side' : 'Show a second side'} onclick={() => (wanted = !two)}>
        <PanelRight size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if onSplit}
      <button type="button" class="act" aria-label="Split right: terminal on {pane.hostName}" title="Split right (Alt+Shift+=)" onclick={() => onSplit('right')}>
        <Columns2 size={16} aria-hidden="true" />
      </button>
      <button type="button" class="act" aria-label="Split down: terminal on {pane.hostName}" title="Split down (Alt+Shift+-)" onclick={() => onSplit('bottom')}>
        <Rows2 size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if ownTab}<OwnTabButtons {ownTab} name={pane.hostName} />{/if}
    {#if onClose}
      <button type="button" class="act" aria-label="Close pane on {pane.hostName}" title="Close pane (Alt+Shift+W)" onclick={onClose}>
        <X size={16} aria-hidden="true" />
      </button>
    {/if}
  </header>

  {#if pane.disconnected}
    <div class="restored">
      <p class="small">Restored from a saved layout. Nothing is connected until you connect.</p>
      {#if onReconnect}<Button onclick={onReconnect}>Connect</Button>{/if}
    </div>
  {:else}
    <div class="sides">
      {#snippet view(side: Side)}
        <FileSide
          {side}
          titled={side !== own || two}
          onCopy={two && other ? (rows) => void copy(side, rows) : undefined}
          onEdit={(name) => void edit(side, name)}
          onPick={(files) => void upload(side, picked(files))}
          onDragRows={(rows) => ((dragged = rows ? { from: side, rows } : null), rows || (over = null))}
          onDragOver={(e) => dragOver(side, e)}
          onDragLeave={dragLeave}
          onDrop={(e) => drop(side, e)}
          dropping={over === side}
          onLeave={side === own ? undefined : () => (other = null)}
          onShowHostKey={side === own ? onShowHostKey : undefined}
          onChangeLogin={side === own && changeLogin?.can(pane.workspace)
            ? (refused) =>
                changeLogin.open({
                  workspace: pane.workspace,
                  hostId: pane.hostId,
                  hostName: pane.hostName,
                  endpointId: pane.endpointId,
                  kind: 'ssh',
                  refused,
                })
            : undefined}
          bind:pathField={() => (side === own ? pathField : undefined), (v) => side === own && (pathField = v)}
        />
      {/snippet}
      {@render view(own)}
      {#if two}
        {#if other}
          {#key other}{@render view(other)}{/key}
        {:else}
          <div class="choose" role="group" aria-label="Second side">
            <p class="small">Copy files to or from {desktop ? 'another host or a folder of this computer' : 'another host'}. Nothing connects until you choose.</p>
            {#if hosts}
              <Button onclick={pickHost}>{#snippet icon()}<Server />{/snippet}Choose a host…</Button>
            {/if}
            {#if desktop}
              <Button onclick={openFolder}>{#snippet icon()}<FolderOpen />{/snippet}Open a folder…</Button>
              {#if folders.length > 0}
                <ul aria-label="Open folders">
                  {#each folders as f (f.id)}
                    <li>
                      <Button onclick={() => useFolder(f)}>{f.name}</Button>
                      <span class="mono-small muted name">{f.path}</span>
                      <Button variant="ghost" aria-label="Forget folder {f.name}" onclick={() => forget(f)}>Forget</Button>
                    </li>
                  {/each}
                </ul>
              {/if}
              {#if otherError}<p class="lr-field__error" role="alert">{otherError}</p>{/if}
            {/if}
          </div>
        {/if}
      {/if}
    </div>
    <FileQueue {uploads} {jobs} {hostName} onRetryUpload={retryUpload} onRetryJob={retryJob} />
    <p class="keys small">
      Keys: arrows move, Space select, Enter open, Backspace up, F2 rename, Delete delete, F5 copy to the other side, F7 new folder, Shift+F10 menu.
    </p>
  {/if}
</section>

{#if choosing}
  <Dialog title="Choose the second host" onClose={() => (choosing = null)}>
    {#if hosts}<HostChooser hosts={choosing.hosts} bind:chosen={choosing.chosen} max={1} />{/if}
    {#if !choosing.complete}<p class="lr-dialog__notice">Not every host of the workspace could be listed.</p>{/if}
    {#if choosing.error}<p class="lr-field__error" role="alert">{choosing.error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={() => (choosing = null)}>Cancel</Button>
      <Button variant="primary" disabled={choosing.chosen.length === 0} onclick={openHost}>Open files</Button>
    </div>
  </Dialog>
{/if}

{#if question}
  {#key question}
    <Dialog title={question.title} onClose={() => answer(null)}>
      <p class="lr-dialog__body">{question.body}</p>
      {#if question.list.length > 0}
        <ul class="lr-dialog__list">
          {#each question.list.slice(0, 10) as item, i (i)}<li class="lr-dialog__value">{item}</li>{/each}
          {#if question.list.length > 10}<li>and {question.list.length - 10} more</li>{/if}
        </ul>
      {/if}
      <div class="lr-dialog__actions">
        <Button onclick={() => answer(null)}>Cancel</Button>
        {#each question.answers as a (a.value)}
          <Button variant={a.variant} onclick={() => answer(a.value)}>{a.label}</Button>
        {/each}
      </div>
    </Dialog>
  {/key}
{/if}

{#if editing}
  {@const e = editing}
  <FileEditDialog host={e.host} dir={e.dir} name={e.name} onClose={() => (editing = null)} onSaved={() => void e.side.reload()} />
{/if}

<style>
  .pane {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
    min-height: 0;
    background: var(--bg-100);
    color: var(--ink-100);
    container-type: inline-size;
  }

  .hidden {
    display: none;
  }

  .head {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-3);
    background: var(--bg-100);
    border-bottom: 1px solid var(--border-100);
  }

  /* The environment's top edge, as on the tab and on terminal panes. */
  .edge-prod {
    box-shadow: inset 0 3px 0 var(--env-prod);
  }

  .edge-staging {
    box-shadow: inset 0 3px 0 var(--env-staging);
  }

  .edge-lab {
    box-shadow: inset 0 3px 0 var(--env-lab);
  }

  .head.focused {
    border-bottom: 2px solid var(--accent);
  }

  .act {
    display: inline-flex;
    padding: var(--space-1);
    border: none;
    background: none;
    color: var(--ink-200);
    cursor: pointer;
    border-radius: var(--radius-md);
  }

  .act:hover,
  .act[aria-pressed='true'] {
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .act:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .name {
    overflow-wrap: anywhere;
  }

  .muted {
    color: var(--ink-200);
  }

  .state {
    margin-left: auto;
  }

  .sides {
    display: flex;
    flex: 1;
    gap: 1px;
    min-height: 0;
    overflow: auto;
    background: var(--border-100);
  }

  .sides > :global(*) {
    background: var(--bg-100);
  }

  /* Two sides stand one above the other where the pane is narrow. */
  @container (max-width: 45rem) {
    .sides {
      flex-direction: column;
    }

    .sides > :global(*) {
      flex: 1 0 auto;
      max-height: 100%;
    }
  }

  .choose {
    display: flex;
    flex: 1 1 0;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-2);
    padding: var(--space-4);
    min-width: 0;
  }

  .choose p,
  .choose ul {
    margin: 0;
  }

  .choose ul {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding: 0;
    list-style: none;
  }

  .choose li {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }

  .restored {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-3);
  }

  .keys {
    margin: 0;
    padding: var(--space-1) var(--space-3);
    border-top: 1px solid var(--border-100);
    color: var(--ink-200);
  }

  /* A short window keeps the room for the files. */
  @media (max-height: 45rem) {
    .keys {
      display: none;
    }
  }
</style>
