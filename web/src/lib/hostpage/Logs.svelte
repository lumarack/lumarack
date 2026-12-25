<!--
  The logs of a host (R0.16): the journal by source, the files below /var/log
  and the containers on the left, the chosen log on the right. A log that only
  root may read says so and asks for sudo first.
-->
<script lang="ts">
  import Lock from '@lucide/svelte/icons/lock';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import { onMount, untrack } from 'svelte';
  import Button from '../components/Button.svelte';
  import { containerLogs, failureText, listContainers, listLogFiles, readJournal, readLogFile, type Container, type JournalSource, type LogFiles } from '../servertools/api';
  import type { LogPick, ToolsContext } from '../servertools/context';
  import { bytes } from '../servertools/format';
  import LogView from '../servertools/LogView.svelte';
  import { byText } from '../sort';
  import type { HostPage } from './host-pages.svelte';

  let { ctx, page, visible }: { ctx: ToolsContext; page: HostPage; visible: boolean } = $props();

  let pick = $state.raw<LogPick>(untrack(() => page.log?.pick ?? { kind: 'journal', source: '' }));
  let files = $state.raw<LogFiles | null>(null);
  let filesError = $state('');
  let containers = $state.raw<Container[] | null>(null);
  let find = $state('');
  let allFiles = $state(false);

  const journal = $derived(ctx.overview.systemd.journal);
  const docker = $derived(ctx.overview.docker.state === 'direct' || ctx.overview.docker.state === 'sudo');
  const sources: [JournalSource, string][] = [
    ['', 'System journal'],
    ['kernel', 'Kernel'],
    ['ssh', 'SSH logins'],
    ['cron', 'Cron'],
  ];

  async function load() {
    const [f, c] = await Promise.all([listLogFiles(ctx.api, ctx.target), docker ? listContainers(ctx.api, ctx.target) : null]);
    if (f.ok) [files, filesError] = [f.data, ''];
    else [files, filesError] = [null, failureText(f)];
    containers = c?.ok ? c.data.containers : null;
  }

  // Again when sudo went on or off: more or fewer files can be read.
  let known = -1;
  $effect(() => {
    const now = page.tools.rootChanges;
    if (now === known) return;
    known = now;
    untrack(() => void load());
  });

  // A log another section asked for.
  let asked = untrack(() => page.log?.n ?? 0);
  $effect(() => {
    const log = page.log;
    if (log && log.n !== asked) {
      asked = log.n;
      pick = log.pick;
    }
  });
  onMount(() => () => (page.log = null));

  const keyOf = (p: LogPick) =>
    p.kind === 'journal' ? `journal ${p.source}` : p.kind === 'unit' ? `unit ${p.unit}` : p.kind === 'file' ? `file ${p.path}` : `container ${p.id}`;
  const current = $derived(keyOf(pick));
  const nameOf = (p: LogPick) =>
    p.kind === 'journal' ? sources.find((s) => s[0] === p.source)![1] : p.kind === 'unit' ? p.unit : p.kind === 'file' ? p.path : p.name;

  let order = $state<'' | 'name' | 'size' | 'changed'>('');
  const shownFiles = $derived.by(() => {
    const q = find.trim().toLowerCase();
    const found = (files?.files ?? []).filter((f) => !q || f.path.toLowerCase().includes(q));
    if (order === 'name') return found.toSorted((a, b) => byText(a.path, b.path));
    if (order === 'size') return found.toSorted((a, b) => b.size - a.size);
    if (order === 'changed') return found.toSorted((a, b) => (Date.parse(b.changed) || 0) - (Date.parse(a.changed) || 0));
    return found;
  });
  const fold = 12;
  const file = $derived(pick.kind === 'file' ? files?.files.find((f) => pick.kind === 'file' && f.path === pick.path) : undefined);
  /** Whether the chosen file is one that this login cannot read as it is. */
  const lockedFile = $derived(pick.kind === 'file' && !!file && !file.readable);
  /** The journal shows such a login its own messages only. */
  const ownOnly = $derived((pick.kind === 'journal' || pick.kind === 'unit') && journal === 'own');
</script>

{#snippet source(p: LogPick, label: string, mono: boolean, note: string, disabled = '')}
  <li>
    <button
      type="button"
      class="source"
      class:mono-small={mono}
      aria-current={current === keyOf(p) ? 'true' : undefined}
      aria-disabled={disabled ? 'true' : undefined}
      title={disabled || undefined}
      onclick={() => !disabled && (pick = p)}
    >
      <span class="grow">{label}</span>
      {#if note}<span class="small note">{note}</span>{/if}
    </button>
  </li>
{/snippet}

{#snippet needsSudo(what: string)}
  <div class="panel">
    <p class="body"><Lock size={16} aria-hidden="true" /> {what}</p>
    {#if ctx.root.state === 'ask' && ctx.askSudo}
      <Button variant="primary" onclick={ctx.askSudo}>Turn on sudo</Button>
    {:else if ctx.root.state === 'blocked'}
      <p class="small st-muted">{ctx.root.reason}</p>
    {/if}
  </div>
{/snippet}

<div class="st-bar">
  <h2 class="heading-2 grow">Logs</h2>
  <Button onclick={() => void load()}>{#snippet icon()}<RefreshCw />{/snippet}Refresh sources</Button>
</div>
<div class="logs">
  <nav class="panel sources" aria-label="Log sources">
    <h3 class="label">System</h3>
    <ul>
      {#each sources as [id, label] (id)}
        {@render source({ kind: 'journal', source: id }, label, false, journal === 'own' ? 'own only' : '', journal === 'no' ? 'This login cannot read a systemd journal on this host.' : '')}
      {/each}
      {#if pick.kind === 'unit'}{@render source(pick, pick.unit, true, '')}{/if}
    </ul>
    <h3 class="label">Files in /var/log</h3>
    {#if filesError}
      <p class="small">{filesError}</p>
    {:else if !files}
      <p class="small st-muted" role="status">Reading…</p>
    {:else}
      {#if files.files.length > fold}
        <input class="lr-input" type="search" aria-label="Find a log file" placeholder="Find a log file" bind:value={find} />
      {/if}
      {#if files.files.length > 1}
        <label class="small">
          Sort files
          <select class="lr-input" bind:value={order}>
            <option value="">As listed</option>
            <option value="name">By name</option>
            <option value="size">Largest first</option>
            <option value="changed">Newest first</option>
          </select>
        </label>
      {/if}
      <ul>
        {#each allFiles || find ? shownFiles : shownFiles.slice(0, fold) as f (f.path)}
          {@render source(
            { kind: 'file', path: f.path },
            f.path.replace('/var/log/', ''),
            true,
            f.kind === 'compressed' ? 'compressed' : f.kind === 'binary' ? 'not text' : f.readable ? '' : 'needs root',
            f.kind === 'compressed' ? 'Compressed files are not shown. Open them in a terminal.' : f.kind === 'binary' ? 'This file is not plain text.' : '',
          )}
        {:else}
          <li class="small st-muted">{files.files.length ? 'No file matches.' : 'No files found.'}</li>
        {/each}
      </ul>
      {#if !find && shownFiles.length > fold}
        <Button variant="ghost" onclick={() => (allFiles = !allFiles)}>{allFiles ? 'Show fewer' : `Show all ${shownFiles.length}`}</Button>
      {/if}
      {#if files.hidden > 0}
        <p class="small st-muted">{files.hidden} folder{files.hidden === 1 ? '' : 's'} can only be listed by root.</p>
      {/if}
      {#if files.cut}<p class="small st-muted">There are more files than are listed.</p>{/if}
    {/if}
    {#if containers?.length}
      <h3 class="label">Containers</h3>
      <ul>
        {#each containers as c (c.id)}{@render source({ kind: 'container', id: c.id, name: c.name }, c.name, true, c.state === 'running' ? '' : c.state)}{/each}
      </ul>
    {/if}
  </nav>
  <div class="log">
    <h3 class="body strong">{nameOf(pick)}{#if file}<span class="small st-muted"> {bytes(file.size)}</span>{/if}</h3>
    {#if (pick.kind === 'journal' || pick.kind === 'unit') && journal === 'no'}
      <p class="small">This login cannot read a systemd journal on this host.</p>
    {:else if lockedFile}
      {@render needsSudo('Only root may read this file.')}
    {:else}
      {#if ownOnly}{@render needsSudo('This login sees only its own messages in the journal.')}{/if}
      {#key `${current} ${page.tools.rootChanges}`}
        {@const p = pick}
        {#if p.kind === 'journal' || p.kind === 'unit'}
          <LogView
            label={nameOf(p)}
            journal
            {visible}
            load={(q) => readJournal(ctx.api, ctx.target, { ...q, source: p.kind === 'journal' ? p.source : '', unit: p.kind === 'unit' ? p.unit : '' })}
          />
        {:else if p.kind === 'file'}
          <LogView label={p.path} {visible} load={({ lines, after, search }) => readLogFile(ctx.api, ctx.target, { path: p.path, lines, after, search })} />
        {:else}
          <LogView label="Log of {p.name}" {visible} load={({ lines, after, search }) => containerLogs(ctx.api, ctx.target, { id: p.id, lines, after, search })} />
        {/if}
      {/key}
    {/if}
  </div>
</div>

<style>
  .grow {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  h2,
  h3,
  p {
    margin: 0;
  }

  .logs {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    gap: var(--space-4);
  }

  .panel {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-2);
    padding: var(--space-3);
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-lg);
  }

  .sources {
    align-items: stretch;
    flex: 1 1 15rem;
    min-width: 0;
  }

  .log {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    flex: 4 1 30rem;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  ul {
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .label {
    color: var(--ink-200);
  }

  .strong {
    font-weight: 600;
  }

  .source {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    width: 100%;
    min-height: 32px;
    padding: var(--space-1) var(--space-2);
    border: 0;
    border-radius: var(--radius-md);
    background: none;
    color: inherit;
    text-align: left;
    cursor: pointer;
  }

  .source:hover {
    background: var(--bg-200);
  }

  .source[aria-current] {
    background: var(--accent-subtle);
    font-weight: 600;
  }

  .source[aria-disabled] {
    color: var(--ink-200);
    cursor: not-allowed;
  }

  .source:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .note {
    color: var(--ink-200);
  }
</style>
