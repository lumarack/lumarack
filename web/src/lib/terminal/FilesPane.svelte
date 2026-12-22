<!--
  A host's files over SFTP: the host and its environment above the listing
  (as on terminal panes), a path bar, breadcrumbs, a table of the directory,
  a download link per regular file, and uploads with progress. Every name,
  link target and path is Svelte text, never HTML (T21). Downloads are
  plain same-origin links that the browser streams to disk; an upload asks
  before it replaces a file and, on prod, before every file.
-->
<script lang="ts">
  import ArrowUp from '@lucide/svelte/icons/arrow-up';
  import Columns2 from '@lucide/svelte/icons/columns-2';
  import FileIcon from '@lucide/svelte/icons/file';
  import Folder from '@lucide/svelte/icons/folder';
  import FolderOpen from '@lucide/svelte/icons/folder-open';
  import Link from '@lucide/svelte/icons/link';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import Rows2 from '@lucide/svelte/icons/rows-2';
  import Upload from '@lucide/svelte/icons/upload';
  import X from '@lucide/svelte/icons/x';
  import { onDestroy, onMount, tick } from 'svelte';
  import { errorText, getApi, type ApiError, type Upload as Transfer } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { crumbs, downloadHref, formatSize, formatTime, joinPath, listFiles, maxUpload, parentOf, uploadFile, type Entry, type Listing } from './files';
  import type { Environment } from '../types';
  import { resolvedSettings } from '../workspace/api';
  import { credentialCodes, hostKeyCodes } from './session.svelte';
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
    onShowHostKey: () => void;
    /** Connect on a pane from a saved layout (T9.2d), which lists nothing until then. */
    onReconnect?: () => void;
  }

  let { pane, visible, focused = false, onSplit, onClose, onShowHostKey, onReconnect }: Props = $props();

  const api = getApi();
  const env = $derived(pane.environment ?? 'none');
  const prod = $derived(pane.environment === 'prod');

  let listing = $state<Listing | null>(null);
  let loading = $state(true);
  let failure = $state<ApiError | null>(null);
  /** The path last asked for, which Retry asks for again. */
  let wanted = '';
  let pathInput = $state('');
  let pathField = $state<HTMLInputElement>();
  let picker = $state<HTMLInputElement>();
  let gen = 0;

  async function load(path: string) {
    const mine = ++gen;
    wanted = path;
    loading = true;
    const res = await listFiles(api, pane, path);
    if (mine !== gen) return;
    loading = false;
    if (res.ok) {
      listing = res.data;
      failure = null;
      pathInput = res.data.path;
    } else {
      failure = res;
    }
  }

  onMount(() => {
    // A pane that waits for Connect opens no SFTP connection (T9.2d).
    if (pane.disconnected) loading = false;
    else void load('');
  });

  // A tab that comes to the front gives its focused pane (or its only one) the keyboard.
  $effect(() => {
    if (!visible || !(focused || !onClose)) return;
    void tick().then(() => pathField?.focus());
  });

  /** Where an entry leads: a directory to list, a file to download, or nothing. */
  function actionOf(e: Entry): 'open' | 'download' | null {
    if (e.unsafe) return null;
    const k = e.kind === 'link' ? e.targetKind : e.kind;
    if (k === 'dir') return 'open';
    if (k === 'file') return 'download';
    // A link the host did not resolve: listing it shows what it is.
    return e.kind === 'link' && k === '' ? 'open' : null;
  }

  // Uploads: one at a time, each confirmed where needed.
  let queue: { file: File; dir: string }[] = [];
  let running = false;
  let current = $state<{ name: string; sent: number; total: number; transfer: Transfer<unknown> | null } | null>(null);
  let uploadNotice = $state('');
  let ask = $state<{ title: string; body: string; action: string; resolve: (yes: boolean) => void } | null>(null);
  let dropping = $state(false);

  const confirm = (title: string, body: string, action: string) =>
    new Promise<boolean>((resolve) => (ask = { title, body, action, resolve }));

  function answer(yes: boolean) {
    const a = ask;
    ask = null;
    a?.resolve(yes);
  }

  // Closing the pane stops its upload and drops the rest, as Cancel does.
  let destroyed = false;
  onDestroy(() => {
    destroyed = true;
    queue = [];
    current?.transfer?.abort();
    answer(false);
  });

  /** Uploads go to the listed directory, so only while the listing is what the path bar shows. */
  const canUpload = $derived(!!listing && !loading && !failure);

  function enqueue(files: FileList | File[] | null | undefined) {
    if (!canUpload || !listing || !files || files.length === 0) return;
    uploadNotice = '';
    for (const file of Array.from(files)) queue.push({ file, dir: listing.path });
    if (!running) void run();
  }

  /**
   * The host's environment as the server resolves it now: the pane's may be
   * stale (the host may have become prod since it opened). Every open pane
   * on that host takes it; unknown counts as prod, so the upload asks.
   */
  async function freshProd(): Promise<boolean> {
    let res;
    try {
      res = await resolvedSettings(api, pane.workspace, { host: pane.hostId });
    } catch {
      return true;
    }
    if (!res.ok) return true;
    pane.environment = (res.data.environment.value as Environment | null) ?? null;
    return pane.environment === 'prod';
  }

  async function run() {
    running = true;
    let dir = '';
    const onProd = await freshProd();
    while (queue.length > 0 && !destroyed) {
      const next = queue.shift()!;
      dir = next.dir;
      if ((await uploadOne(next.file, next.dir, onProd)) === 'stop') queue = [];
    }
    running = false;
    current = null;
    if (!destroyed && listing && listing.path === dir) await load(dir);
  }

  async function uploadOne(file: File, dir: string, onProd: boolean): Promise<'ok' | 'skip' | 'stop'> {
    const target = joinPath(dir, file.name);
    if (file.size > maxUpload) {
      uploadNotice = `${file.name} is larger than 2 GiB and was not uploaded.`;
      return 'skip';
    }
    if (onProd && !(await confirm(`Upload to prod host ${pane.hostName}?`, `${file.name} will be written to ${target} on ${pane.hostName}, a production host.`, 'Upload'))) {
      return 'skip';
    }
    const exists = listing?.path === dir && listing.entries.some((e) => !e.unsafe && e.name === file.name);
    let overwrite = exists && (await confirm(`Replace ${file.name}?`, `${target} exists on ${pane.hostName}. Uploading replaces its contents.`, 'Replace'));
    if (exists && !overwrite) return 'skip';
    for (;;) {
      if (destroyed) return 'stop';
      current = { name: file.name, sent: 0, total: file.size, transfer: null };
      const transfer = uploadFile(api, pane, dir, file.name, overwrite, file, (sent, total) => {
        if (current) current = { ...current, sent, total };
      });
      current.transfer = transfer;
      const res = await transfer.done;
      if (res.ok) return 'ok';
      if (res.code === 'cancelled') {
        uploadNotice = res.message;
        return 'stop';
      }
      // The listing was out of date: the name exists after all.
      if (res.code === 'exists' && !overwrite) {
        current = null;
        if (await confirm(`Replace ${file.name}?`, `${target} exists on ${pane.hostName}. Uploading replaces its contents.`, 'Replace')) {
          overwrite = true;
          continue;
        }
        return 'skip';
      }
      uploadNotice = `${file.name}: ${errorText(res)}`;
      return 'skip';
    }
  }

  function dragOver(e: DragEvent) {
    if (!canUpload || !Array.from(e.dataTransfer?.types ?? []).includes('Files')) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = 'copy';
    dropping = true;
  }

  function dragLeave(e: DragEvent) {
    if (!(e.currentTarget as HTMLElement).contains(e.relatedTarget as Node | null)) dropping = false;
  }

  function drop(e: DragEvent) {
    dropping = false;
    if (!canUpload || !Array.from(e.dataTransfer?.types ?? []).includes('Files')) return;
    e.preventDefault();
    enqueue(e.dataTransfer?.files);
  }

  const percent = (c: { sent: number; total: number }) => (c.total > 0 ? Math.floor((c.sent / c.total) * 100) : 0);
</script>

<section
  class="pane"
  class:hidden={!visible}
  class:dropping
  aria-label="Files on {pane.hostName}"
  ondragover={dragOver}
  ondragleave={dragLeave}
  ondrop={drop}
>
  <header class="head edge-{env}" class:focused>
    <FolderOpen size={16} aria-hidden="true" />
    <span class="label name">{pane.hostName}</span>
    <EnvironmentTag environment={pane.environment} />
    <span class="mono-small muted">{pane.endpoint}</span>
    <span class="state small">
      {#if loading}<span role="status">Loading…</span>{/if}
    </span>
    {#if onSplit}
      <button type="button" class="act" aria-label="Split right: terminal on {pane.hostName}" title="Split right (Alt+Shift+=)" onclick={() => onSplit('right')}>
        <Columns2 size={16} aria-hidden="true" />
      </button>
      <button type="button" class="act" aria-label="Split down: terminal on {pane.hostName}" title="Split down (Alt+Shift+-)" onclick={() => onSplit('bottom')}>
        <Rows2 size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if onClose}
      <button type="button" class="act" aria-label="Close pane on {pane.hostName}" title="Close pane (Alt+Shift+W)" onclick={onClose}>
        <X size={16} aria-hidden="true" />
      </button>
    {/if}
  </header>

  {#if pane.disconnected}
    <div class="body">
      <div class="failed">
        <p class="small">Restored from a saved layout. Nothing is connected until you connect.</p>
        {#if onReconnect}<Button onclick={onReconnect}>Connect</Button>{/if}
      </div>
    </div>
  {:else}
  <div class="bar">
    <Button variant="ghost" aria-label="Up one directory" title="Up" disabled={!listing || listing.path === '/'} onclick={() => listing && load(parentOf(listing.path))}>
      {#snippet icon()}<ArrowUp />{/snippet}
    </Button>
    <Button variant="ghost" aria-label="Refresh" title="Refresh" onclick={() => load(listing?.path ?? wanted)}>
      {#snippet icon()}<RefreshCw />{/snippet}
    </Button>
    <form
      class="path"
      onsubmit={(e) => {
        e.preventDefault();
        void load(pathInput.trim());
      }}
    >
      <label class="lr-visually-hidden" for="path-{pane.id}">Path on {pane.hostName}</label>
      <input id="path-{pane.id}" class="lr-input lr-input--mono" bind:this={pathField} bind:value={pathInput} spellcheck="false" autocomplete="off" />
      <Button type="submit">Go</Button>
    </form>
    <Button disabled={!canUpload} onclick={() => picker?.click()}>
      {#snippet icon()}<Upload />{/snippet}Upload
    </Button>
    <input
      bind:this={picker}
      class="lr-visually-hidden"
      type="file"
      multiple
      tabindex="-1"
      aria-hidden="true"
      onchange={(e) => {
        enqueue(e.currentTarget.files);
        e.currentTarget.value = '';
      }}
    />
  </div>

  {#if listing}
    <nav class="crumbs" aria-label="Path parts">
      {#each crumbs(listing.path) as c, i (c.path)}
        {#if i > 1}<span class="muted" aria-hidden="true">/</span>{/if}
        <button type="button" class="crumb mono-small" aria-current={c.path === listing.path ? 'location' : undefined} onclick={() => load(c.path)}>{c.name}</button>
      {/each}
    </nav>
  {/if}

  {#if current}
    <div class="upload small">
      <span class="name-cell">Uploading {current.name}</span>
      <progress max={current.total || 1} value={current.sent} aria-label="Upload of {current.name}"></progress>
      <span role="status">{percent(current)}%</span>
      <Button onclick={() => current?.transfer?.abort()}>Cancel</Button>
    </div>
  {/if}
  {#if uploadNotice}
    <p class="notice small" role="alert">{uploadNotice}</p>
  {/if}

  <div class="body">
    {#if failure}
      <div class="failed">
        <p class="small" role="alert">{errorText(failure)}</p>
        {#if failure.code && hostKeyCodes.includes(failure.code)}
          <Button onclick={onShowHostKey}>Show host key</Button>
        {:else if failure.code && credentialCodes.includes(failure.code)}
          <Button onclick={onShowHostKey}>Show host settings</Button>
        {/if}
        <Button onclick={() => load(wanted)}>Retry</Button>
      </div>
    {/if}
    {#if listing}
      {#if listing.truncated}
        <p class="notice small" role="status">The directory has more entries than the 10,000 shown.</p>
      {/if}
      <table class="lr-hosttable">
        <caption class="lr-visually-hidden">Files in {listing.path}</caption>
        <thead>
          <tr><th scope="col">Name</th><th scope="col">Size</th><th scope="col">Modified</th><th scope="col">Mode</th></tr>
        </thead>
        <tbody>
          {#each listing.entries as e, i (i)}
            {@const act = actionOf(e)}
            {@const full = joinPath(listing.path, e.name)}
            <tr class="lr-hostrow" class:unsafe={e.unsafe}>
              <td><span class="name-cell">
                {#if e.kind === 'dir'}<Folder size={16} aria-hidden="true" />{:else if e.kind === 'link'}<Link size={16} aria-hidden="true" />{:else}<FileIcon size={16} aria-hidden="true" />{/if}
                {#if act === 'open'}
                  <button type="button" class="entry mono-small" onclick={() => load(full)}>{e.name}{#if e.kind === 'link'}{` → ${e.target}`}{/if}</button>
                {:else if act === 'download'}
                  <a class="entry mono-small" href={downloadHref(pane, full)} download="" aria-label="Download {e.name}">{e.name}{#if e.kind === 'link'}{` → ${e.target}`}{/if}</a>
                {:else}
                  <span class="mono-small">{e.name}{#if e.kind === 'link'}{` → ${e.target}`}{/if}</span>
                  {#if e.unsafe}<span class="small">(name not safe to use: no actions)</span>{/if}
                {/if}
              </span></td>
              <td class="lr-hostrow__meta">{e.kind === 'file' ? formatSize(e.size) : ''}</td>
              <td class="lr-hostrow__meta">{formatTime(e.modified)}</td>
              <td class="lr-hostrow__addr">{e.mode}</td>
            </tr>
          {:else}
            <tr class="lr-hostrow"><td colspan="4" class="lr-hostrow__meta">This directory is empty.</td></tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </div>
  {/if}
</section>

{#if ask}
  {#key ask}
    <Dialog title={ask.title} onClose={() => answer(false)}>
      <p class="lr-dialog__body">{ask.body}</p>
      <div class="lr-dialog__actions">
        <Button onclick={() => answer(false)}>Cancel</Button>
        <Button variant={prod ? 'danger' : 'primary'} onclick={() => answer(true)}>{ask.action}</Button>
      </div>
    </Dialog>
  {/key}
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
  }

  .hidden {
    display: none;
  }

  .pane.dropping {
    outline: 2px dashed var(--accent);
    outline-offset: -2px;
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

  .act:hover {
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .act:focus-visible,
  .crumb:focus-visible,
  .entry:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .name {
    overflow-wrap: anywhere;
  }

  .muted,
  .state {
    color: var(--ink-200);
  }

  .state {
    margin-left: auto;
  }

  .bar,
  .upload,
  .failed {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-3);
  }

  .path {
    display: flex;
    flex: 1;
    gap: var(--space-2);
    min-width: 12rem;
  }

  .path input {
    flex: 1;
    min-width: 0;
  }

  .crumbs {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-1);
    padding: 0 var(--space-3) var(--space-2);
  }

  .crumb,
  .entry {
    padding: 0 var(--space-1);
    border: none;
    background: none;
    color: var(--ink-100);
    font: inherit;
    text-align: left;
    cursor: pointer;
    border-radius: var(--radius-md);
    text-decoration: underline;
    text-underline-offset: 2px;
    overflow-wrap: anywhere;
  }

  .crumb[aria-current] {
    text-decoration: none;
    font-weight: 600;
  }

  .upload progress {
    flex: 1;
    min-width: 6rem;
    accent-color: var(--accent);
  }

  .notice,
  .failed {
    margin: 0;
    padding: var(--space-2) var(--space-3);
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .failed p {
    margin: 0;
    flex: 1;
  }

  .body {
    flex: 1;
    min-height: 0;
    overflow: auto;
  }

  .name-cell {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    white-space: normal;
    overflow-wrap: anywhere;
  }

  .unsafe td {
    color: var(--ink-200);
  }
</style>
