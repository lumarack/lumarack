<!--
  One side of the file view: whose files and their environment, the path, the
  actions, and the listing. The listing is a grid that works by keyboard:
  arrows move, Space selects, Enter opens, Backspace goes up, F2 renames,
  Delete deletes, F5 copies to the other side, F7 makes a folder, Shift+F10 or
  the Menu key (or a right click) opens the actions. The rows the actions apply
  to are one list (side.targets): highlighted, aria-selected and named. Every name,
  link target and path is Svelte text (T21); an entry with an unsafe name has
  no actions.
-->
<script lang="ts">
  import { apiHref } from '../team/team';
  import ArrowUp from '@lucide/svelte/icons/arrow-up';
  import ArrowLeftRight from '@lucide/svelte/icons/arrow-left-right';
  import DownloadIcon from '@lucide/svelte/icons/download';
  import FileIcon from '@lucide/svelte/icons/file';
  import FilePen from '@lucide/svelte/icons/file-pen';
  import Folder from '@lucide/svelte/icons/folder';
  import FolderPlus from '@lucide/svelte/icons/folder-plus';
  import FolderUp from '@lucide/svelte/icons/folder-up';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import Link from '@lucide/svelte/icons/link';
  import Pencil from '@lucide/svelte/icons/pencil';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import Trash from '@lucide/svelte/icons/trash';
  import Upload from '@lucide/svelte/icons/upload';
  import X from '@lucide/svelte/icons/x';
  import { tick, untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import { getShell } from '../shell';
  import { saveText, savesInGo } from '../save/save';
  import Menu, { type MenuItem } from '../components/Menu.svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { crumbs, downloadHref, formatSize, formatTime, sftpChmod, type Row } from './files';
  import { isFile, opens, type Side, type SortKey } from './file-side.svelte';
  import SshAskForm from '../credentials/SshAsk.svelte';
  import { askCodes, SshAsk } from '../credentials/ssh-ask.svelte';
  import { credentialCodes, hostKeyButton, hostKeyCodes } from './session.svelte';

  interface Props {
    side: Side;
    /** Absent while there is no other side to copy to. */
    onCopy?: (rows: Row[]) => void;
    onEdit: (name: string) => void;
    onPick: (files: FileList, folder: boolean) => void;
    /** Rows of this side are being dragged, or stopped being. */
    onDragRows: (rows: Row[] | null) => void;
    onDragOver: (e: DragEvent) => void;
    onDrop: (e: DragEvent) => void;
    /** A drag over this side would be taken. */
    dropping: boolean;
    onDragLeave: (e: DragEvent) => void;
    /** Leaves this side; absent for the pane's own host. */
    onLeave?: () => void;
    onShowHostKey?: () => void;
    /** Opens the host's login, for those who may change it. */
    onChangeLogin?: (refused: boolean) => void;
    pathField?: HTMLInputElement;
    /** Whether the side names its host: the pane's header does for a single side. */
    titled: boolean;
  }

  let {
    side,
    onCopy,
    onEdit,
    onPick,
    onDragRows,
    onDragOver,
    onDrop,
    dropping,
    onDragLeave,
    onLeave,
    onShowHostKey,
    onChangeLogin,
    pathField = $bindable(),
    titled,
  }: Props = $props();

  const api = getApi();
  /** What is asked for when this host's connection lacks something (R0.19). */
  const ask = untrack(() => {
    const r = side.ref;
    return r.kind === 'host' ? new SshAsk(api, { workspace: r.workspace, hostId: r.hostId, hostName: r.hostName, endpointId: r.endpointId }) : null;
  });
  async function retry(login?: string) {
    await side.load(side.wanted, login);
    if (side.failure) ask?.drop();
    else side.notice = (await ask?.connected()) ?? '';
  }

  const native = savesInGo(getShell());
  /** What became of a download that Go saves. */
  let saving = $state('');

  /** Downloads files one after another; a failure or a closed Save panel ends the row. */
  async function download(rows: Row[]) {
    if (!host || saving === 'Saving…') return;
    // Taken now: the side may show another folder before the last one starts.
    const files = rows.map((r) => ({ name: r.name, from: downloadHref(host, side.join(r.name)) }));
    side.notice = '';
    if (!native) {
      for (const [i, f] of files.entries()) {
        // A browser drops downloads started in the same instant.
        if (i > 0) await new Promise((done) => setTimeout(done, 300));
        const a = document.createElement('a');
        a.href = apiHref(f.from);
        a.download = '';
        document.body.append(a);
        a.click();
        a.remove();
      }
      return;
    }
    saving = 'Saving…';
    let saved = 0;
    let last = '';
    for (const f of files) {
      const out = await saveText(api, f.from, f.name);
      if (out.failed) side.notice = files.length === 1 ? out.text : `${f.name}: ${out.text}`;
      if (out.failed || !out.text) break;
      last = out.text;
      saved++;
    }
    saving = saved > 1 ? `Saved ${saved} files.` : last;
  }

  const uid = $props.id();
  const host = $derived(side.ref.kind === 'host' ? side.ref : null);
  const shown = $derived(side.shown);
  const targets = $derived(side.targets);
  const one = $derived(targets.length === 1 ? targets[0] : null);
  const chmodable = $derived(targets.filter((r) => r.kind === 'file' || r.kind === 'dir'));
  /** The same rows by name: what is highlighted and said to be selected. */
  const picked = $derived(new Set(targets.map((r) => r.name)));
  const chosenText = $derived(
    targets.length === 0 ? 'Nothing selected' : one ? `"${one.name}" selected` : `${targets.length} items selected`,
  );
  const downloadBlocked = $derived.by(() => {
    if (targets.length === 0) return 'Select a file first.';
    if (targets.some(opens)) return 'Folders cannot be downloaded. Select files only.';
    return targets.every(isFile) ? '' : 'Only files can be downloaded.';
  });
  /** The row that holds the tab stop. */
  const stop = $derived(shown.some((r) => r.name === side.cursor) ? side.cursor : (shown[0]?.name ?? ''));
  const env = $derived(host?.environment ?? null);
  const danger = $derived(env === 'prod' ? 'danger' : 'primary');

  let picker = $state<HTMLInputElement>();
  let folderPicker = $state<HTMLInputElement>();
  let pathInput = $state('');
  let grid = $state<HTMLTableElement>();
  $effect(() => {
    pathInput = side.path;
  });

  // Entering another directory by keyboard, or a listing read again while a
  // row had the focus, keeps the focus in the listing.
  let keepFocus = false;
  $effect.pre(() => {
    void side.rows;
    if (grid?.querySelector('tbody')?.contains(document.activeElement)) keepFocus = true;
  });
  $effect(() => {
    void side.rows;
    if (!keepFocus) return;
    keepFocus = false;
    void tick().then(() => focusRow());
  });

  const focusRow = () => grid?.querySelector<HTMLElement>('tbody tr[tabindex="0"]')?.focus();

  function go(path: string, keys = false) {
    keepFocus = keys;
    void side.load(path);
  }

  async function move(to: number, range: boolean) {
    const row = shown[Math.max(0, Math.min(shown.length - 1, to))];
    if (!row) return;
    if (range && !row.unsafe) {
      const from = shown.find((r) => r.name === side.cursor);
      if (from && !from.unsafe) side.marked.add(from.name);
      side.marked.add(row.name);
    }
    side.cursor = row.name;
    await tick();
    focusRow();
  }

  function toggle(r: Row) {
    if (r.unsafe) return;
    if (!side.marked.delete(r.name)) side.marked.add(r.name);
  }

  function click(e: MouseEvent, r: Row) {
    if ((e.target as Element).closest('a, button')) {
      side.cursor = r.name;
      return;
    }
    if (e.shiftKey) {
      const a = shown.findIndex((x) => x.name === side.cursor);
      const b = shown.indexOf(r);
      for (const x of shown.slice(Math.min(a < 0 ? b : a, b), Math.max(a, b) + 1)) if (!x.unsafe) side.marked.add(x.name);
    } else if (e.ctrlKey || e.metaKey) {
      const from = shown.find((x) => x.name === side.cursor);
      if (side.marked.size === 0 && from && from !== r && !from.unsafe) side.marked.add(from.name);
      toggle(r);
    } else {
      side.marked.clear();
    }
    side.cursor = r.name;
    (e.currentTarget as HTMLElement).focus();
  }

  let menu = $state<{ label: string; items: MenuItem[]; at: { x: number; y: number } } | null>(null);

  function menuItems(): MenuItem[] {
    const out: MenuItem[] = [];
    const rows = targets;
    const r = one;
    if (r && opens(r)) out.push({ id: 'open', label: 'Open', icon: Folder, run: () => go(side.join(r.name), true) });
    if (!side.ready) return out;
    if (r && host && isFile(r)) out.push({ id: 'edit', label: 'Edit', icon: FilePen, run: () => onEdit(r.name) });
    if (host && !downloadBlocked) out.push({ id: 'download', label: 'Download', icon: DownloadIcon, run: () => void download(rows) });
    if (onCopy) out.push({ id: 'copy', label: 'Copy to other side', icon: ArrowLeftRight, run: () => onCopy(rows) });
    if (r) out.push({ id: 'rename', label: 'Rename', icon: Pencil, separator: out.length > 0, run: () => startName(r) });
    if (host && chmodable.length > 0) out.push({ id: 'modes', label: 'Permissions', icon: KeyRound, run: startModes });
    out.push({ id: 'delete', label: 'Delete', icon: Trash, danger: true, separator: true, run: () => (deleting = rows) });
    return out;
  }

  /** The menu for a row: one outside the selection is selected first. */
  function openMenu(r: Row, el: HTMLElement, at?: { x: number; y: number }) {
    if (r.unsafe) return;
    if (!picked.has(r.name)) side.marked.clear();
    side.cursor = r.name;
    el.focus();
    const items = menuItems();
    if (items.length === 0) return;
    const box = el.getBoundingClientRect();
    const label = one ? `Actions on ${one.name}` : `Actions on ${targets.length} items`;
    menu = { label, items, at: at ?? { x: box.left, y: box.bottom } };
  }

  function contextMenu(e: MouseEvent, r: Row) {
    e.preventDefault();
    openMenu(r, e.currentTarget as HTMLElement, e.clientX || e.clientY ? { x: e.clientX, y: e.clientY } : undefined);
  }

  function activate(r: Row, keys: boolean) {
    if (opens(r)) go(side.join(r.name), keys);
    else if (isFile(r) && host) {
      if (native) void download([r]);
      else grid?.querySelector<HTMLAnchorElement>('tbody tr[tabindex="0"] a')?.click();
    }
  }

  function keydown(e: KeyboardEvent) {
    if (e.altKey || e.defaultPrevented) return;
    const at = shown.findIndex((r) => r.name === stop);
    const row = shown[at];
    const onControl = e.target instanceof Element && !!e.target.closest('a, button');
    if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) {
      const tr = (e.target as Element).closest<HTMLElement>('tbody tr');
      if (!tr) return;
      e.preventDefault();
      if (row) openMenu(row, tr);
      return;
    }
    const actions: Record<string, (() => void) | undefined> = {
      ArrowDown: () => void move(at + 1, e.shiftKey),
      ArrowUp: () => void move(at - 1, e.shiftKey),
      Home: () => void move(0, e.shiftKey),
      End: () => void move(shown.length - 1, e.shiftKey),
      Backspace: side.listed && !side.atRoot ? () => go(side.parent(), true) : undefined,
      Enter: row && !onControl ? () => activate(row, true) : undefined,
      ' ': row && !onControl ? () => ((side.cursor = row.name), toggle(row)) : undefined,
      F2: side.ready && one ? () => startName(one) : undefined,
      Delete: side.ready && targets.length > 0 ? () => (deleting = targets) : undefined,
      F5: onCopy && side.ready && targets.length > 0 ? () => onCopy(targets) : () => {},
      F7: side.ready ? () => startName(null) : () => {},
    };
    let run = actions[e.key];
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'a') run = () => shown.forEach((r) => !r.unsafe && side.marked.add(r.name));
    else if (e.ctrlKey || e.metaKey) return;
    if (!run) return;
    e.preventDefault();
    run();
  }

  // New folder and rename share one dialog.
  let naming = $state<{ row: Row | null } | null>(null);
  let name = $state('');
  let nameError = $state('');
  let busy = $state(false);

  function startName(row: Row | null) {
    naming = { row };
    name = row?.name ?? '';
    nameError = '';
  }

  async function submitName(e: SubmitEvent) {
    e.preventDefault();
    if (!naming || busy || !name || name === naming.row?.name) return;
    busy = true;
    const why = naming.row ? await side.rename(naming.row.name, name) : await side.mkdir(name);
    busy = false;
    if (why) {
      nameError = why;
      return;
    }
    naming = null;
    // The row the dialog was opened from has been listed again.
    await tick();
    focusRow();
  }

  let deleting = $state<Row[] | null>(null);
  const folders = $derived(deleting?.filter((r) => r.kind === 'dir').length ?? 0);

  function confirmDelete() {
    const rows = deleting;
    deleting = null;
    if (rows) void side.remove(rows);
  }

  let modes = $state<Row[] | null>(null);
  let octal = $state('');
  let modeError = $state('');
  const bits = $derived(/^[0-7]{3,4}$/.test(octal) ? parseInt(octal, 8) : null);
  const letters = (n: number) => [...'rwxrwxrwx'].map((c, i) => (n & (0o400 >> i) ? c : '-')).join('');

  /** The permission bits of Go's mode text, such as "-rw-r--r--" or "urwxr-xr-x". */
  function modeBits(mode: string): number {
    const rwx = mode.slice(-9);
    const special = mode.slice(0, -9);
    let n = 0;
    for (let i = 0; i < 9; i++) if (rwx[i] && rwx[i] !== '-') n |= 0o400 >> i;
    if (special.includes('u')) n |= 0o4000;
    if (special.includes('g')) n |= 0o2000;
    if (special.includes('t')) n |= 0o1000;
    return n;
  }

  function startModes() {
    modes = chmodable;
    octal = modeBits(chmodable[0]?.mode ?? '').toString(8).padStart(3, '0');
    modeError = '';
  }

  async function submitModes(e: SubmitEvent) {
    e.preventDefault();
    if (!modes || !host || bits === null || busy) return;
    busy = true;
    const dir = side.path;
    for (const r of modes) {
      const res = await sftpChmod(api, host, dir, r.name, bits);
      if (!res.ok) {
        modeError = `${r.name}: ${errorText(res)}`;
        busy = false;
        await side.reload();
        return;
      }
    }
    busy = false;
    modes = null;
    await side.reload();
  }

  function dragStart(e: DragEvent, r: Row) {
    if (r.unsafe || !onCopy || !e.dataTransfer) return e.preventDefault();
    const rows = side.marked.has(r.name) ? side.targets : [r];
    e.dataTransfer.setData('application/x-lumarack-files', '1');
    e.dataTransfer.effectAllowed = 'copy';
    onDragRows(rows);
  }

  const sortLabels: [SortKey, string][] = [
    ['name', 'Name'],
    ['size', 'Size'],
    ['modified', 'Modified'],
  ];
  const names = (rows: Row[]) => (rows.length === 1 ? rows[0].name : `${rows.length} items`);
</script>

<div
  class="side"
  class:dropping
  role="group"
  aria-label={host ? `Files of ${host.hostName}` : `Folder ${side.label} on this computer`}
  ondragover={onDragOver}
  ondragleave={onDragLeave}
  ondrop={onDrop}
>
  <div class="title" class:lr-visually-hidden={!titled && !side.loading}>
    {#if host && titled}
      <span class="label name">{host.hostName}</span>
      <EnvironmentTag environment={host.environment} />
    {:else if side.ref.kind === 'folder'}
      <span class="label name">This computer</span>
      <span class="mono-small muted name">{side.ref.path}</span>
    {/if}
    <span class="state small">{#if side.loading}<span role="status">Loading…</span>{/if}</span>
    {#if onLeave}
      <Button variant="ghost" aria-label="Close second side" title="Close second side" onclick={onLeave}>
        {#snippet icon()}<X />{/snippet}
      </Button>
    {/if}
  </div>

  <div class="bar">
    <Button variant="ghost" aria-label="Up one directory" title="Up (Backspace)" disabled={!side.listed || side.atRoot} onclick={() => go(side.parent())}>
      {#snippet icon()}<ArrowUp />{/snippet}
    </Button>
    <Button variant="ghost" aria-label="Refresh" title="Refresh" onclick={side.reload}>
      {#snippet icon()}<RefreshCw />{/snippet}
    </Button>
    {#if host}
      <form
        class="path"
        onsubmit={(e) => {
          e.preventDefault();
          go(pathInput.trim());
        }}
      >
        <label class="lr-visually-hidden" for="{uid}-path">Path on {host.hostName}</label>
        <input id="{uid}-path" class="lr-input lr-input--mono" bind:this={pathField} bind:value={pathInput} spellcheck="false" autocomplete="off" />
        <Button type="submit">Go</Button>
      </form>
    {:else}
      <span class="mono-small path where">{side.where}</span>
    {/if}
  </div>

  {#if host && side.listed}
    <nav class="crumbs" aria-label="Path parts">
      {#each crumbs(side.path) as c, i (c.path)}
        {#if i > 1}<span class="muted" aria-hidden="true">/</span>{/if}
        <button type="button" class="crumb mono-small" aria-current={c.path === side.path ? 'location' : undefined} onclick={() => go(c.path)}>{c.name}</button>
      {/each}
    </nav>
  {/if}

  <div class="bar" role="toolbar" aria-label="Actions on {side.label}">
    {#if host}
      <Button disabled={!side.ready} onclick={() => picker?.click()}>{#snippet icon()}<Upload />{/snippet}Upload</Button>
      <Button disabled={!side.ready} onclick={() => folderPicker?.click()}>{#snippet icon()}<FolderUp />{/snippet}Upload folder</Button>
      {#each [false, true] as folder (folder)}
        {@const change = (e: Event & { currentTarget: HTMLInputElement }) => {
          if (e.currentTarget.files) onPick(e.currentTarget.files, folder);
          e.currentTarget.value = '';
        }}
        {#if folder}
          <input bind:this={folderPicker} class="lr-visually-hidden" type="file" webkitdirectory tabindex="-1" aria-hidden="true" onchange={change} />
        {:else}
          <input bind:this={picker} class="lr-visually-hidden" type="file" multiple tabindex="-1" aria-hidden="true" onchange={change} />
        {/if}
      {/each}
    {/if}
    {#if host}
      <Button disabled={!side.ready || !!downloadBlocked} disabledReason={side.ready ? downloadBlocked : undefined} onclick={() => void download(targets)}>
        {#snippet icon()}<DownloadIcon />{/snippet}Download
      </Button>
    {/if}
    {#if onCopy}
      <Button title="Copy to the other side (F5)" disabled={!side.ready || targets.length === 0} onclick={() => onCopy(targets)}>
        {#snippet icon()}<ArrowLeftRight />{/snippet}Copy to other side
      </Button>
    {/if}
    <Button title="New folder (F7)" disabled={!side.ready} onclick={() => startName(null)}>{#snippet icon()}<FolderPlus />{/snippet}New folder</Button>
    <Button title="Rename (F2)" disabled={!side.ready || !one} onclick={() => one && startName(one)}>{#snippet icon()}<Pencil />{/snippet}Rename</Button>
    {#if host}
      <Button disabled={!side.ready || !one || !isFile(one)} onclick={() => one && onEdit(one.name)}>{#snippet icon()}<FilePen />{/snippet}Edit</Button>
      <Button disabled={!side.ready || chmodable.length === 0} onclick={startModes}>{#snippet icon()}<KeyRound />{/snippet}Permissions</Button>
    {/if}
    <Button title="Delete (Delete)" disabled={!side.ready || targets.length === 0} onclick={() => (deleting = targets)}>{#snippet icon()}<Trash />{/snippet}Delete</Button>
    <label class="check small"><input type="checkbox" bind:checked={side.showHidden} /> Show hidden files</label>
    <span class="chosen small" aria-live="polite">{chosenText}</span>
  </div>

  {#if side.notice}<p class="notice small" role="alert">{side.notice}</p>{/if}
  {#if saving}<p class="notice small" role="status">{saving}</p>{/if}

  <div class="body">
    {#if side.failure}
      {@const failure = side.failure}
      {#if ask && failure.code && askCodes.includes(failure.code)}
        {#key failure}
          <SshAskForm {ask} code={failure.code} message={errorText(failure)} key_={failure.kind === 'error' ? failure.key : undefined} onRetry={retry} again="Retry" onShowHost={onShowHostKey} />
        {/key}
      {:else}
      <div class="failed">
        <p class="small" role="alert">{errorText(failure)}</p>
        {#if onShowHostKey && failure.code && hostKeyCodes.includes(failure.code)}
          <Button onclick={onShowHostKey}>{hostKeyButton(failure.code)}</Button>
        {:else if onShowHostKey && failure.code && credentialCodes.includes(failure.code)}
          {#if onChangeLogin}
            <Button variant="primary" onclick={() => onChangeLogin(failure.code === 'auth_failed')}>
              {failure.code === 'auth_failed' ? 'Enter the new login' : 'Enter a login'}
            </Button>
          {/if}
          <Button onclick={onShowHostKey}>Show host settings</Button>
        {/if}
        <Button onclick={() => side.load(side.wanted)}>Retry</Button>
      </div>
      {/if}
    {/if}
    {#if side.listed}
      {#if side.truncated}
        <p class="notice small" role="status">The directory has more entries than the 10,000 shown.</p>
      {/if}
      <!-- svelte-ignore a11y_no_noninteractive_element_to_interactive_role -->
      <table class="lr-hosttable" role="grid" aria-multiselectable="true" bind:this={grid} onkeydown={keydown}>
        <caption class="lr-visually-hidden">Files in {side.where}</caption>
        <thead>
          <tr>
            {#each sortLabels as [key, text] (key)}
              <th scope="col" aria-sort={side.sort.key === key ? (side.sort.asc ? 'ascending' : 'descending') : undefined}>
                <button type="button" class="lr-hosttable__sort" onclick={() => side.sortBy(key)}>
                  {text}{#if side.sort.key === key}<span aria-hidden="true">{side.sort.asc ? ' ↑' : ' ↓'}</span>{/if}
                </button>
              </th>
            {/each}
            {#if host}<th scope="col">Mode</th>{/if}
          </tr>
        </thead>
        <tbody>
          {#each shown as r (r)}
            {@const full = side.join(r.name)}
            {@const link = r.kind === 'link' && r.target ? ` → ${r.target}` : ''}
            <tr
              class="lr-hostrow"
              class:unsafe={r.unsafe}
              tabindex={r.name === stop ? 0 : -1}
              aria-selected={picked.has(r.name)}
              draggable={!r.unsafe && !!onCopy}
              onclick={(e) => click(e, r)}
              ondblclick={(e) => !(e.target as Element).closest('a, button') && activate(r, false)}
              onfocus={() => (side.cursor = r.name)}
              oncontextmenu={(e) => contextMenu(e, r)}
              ondragstart={(e) => dragStart(e, r)}
              ondragend={() => onDragRows(null)}
            >
              <td><span class="name-cell">
                {#if r.kind === 'dir'}<Folder size={16} aria-hidden="true" />{:else if r.kind === 'link'}<Link size={16} aria-hidden="true" />{:else}<FileIcon size={16} aria-hidden="true" />{/if}
                {#if opens(r)}
                  <button type="button" class="entry mono-small" tabindex="-1" onclick={() => go(full)}>{r.name}{link}</button>
                {:else if isFile(r) && host && native}
                  <button type="button" class="entry mono-small" tabindex="-1" aria-label="Download {r.name}" onclick={() => download([r])}>{r.name}{link}</button>
                {:else if isFile(r) && host}
                  <a class="entry mono-small" tabindex="-1" draggable="false" href={apiHref(downloadHref(host, full))} download="" aria-label="Download {r.name}">{r.name}{link}</a>
                {:else}
                  <span class="mono-small">{r.name}{link}</span>
                  {#if r.unsafe}<span class="small">(name not safe to use: no actions)</span>{/if}
                {/if}
              </span></td>
              <td class="lr-hostrow__meta">{r.kind === 'file' ? formatSize(r.size) : ''}</td>
              <td class="lr-hostrow__meta">{formatTime(r.modified)}</td>
              {#if host}<td class="lr-hostrow__addr">{r.mode}</td>{/if}
            </tr>
          {:else}
            <tr class="lr-hostrow" tabindex="0"><td colspan={host ? 4 : 3} class="lr-hostrow__meta">
              {side.rows.length > 0 ? 'Only hidden files here.' : 'This directory is empty.'}
            </td></tr>
          {/each}
        </tbody>
      </table>
    {/if}
  </div>
</div>

{#if menu}
  {#key menu}
    <Menu label={menu.label} items={menu.items} at={menu.at} onClose={() => (menu = null)} />
  {/key}
{/if}

{#if naming}
  <Dialog title={naming.row ? `Rename ${naming.row.name}` : `New folder on ${side.label}`} onClose={() => (naming = null)}>
    <form class="lr-dialog__form" onsubmit={submitName}>
      <p class="lr-dialog__body">{#if host}<EnvironmentTag environment={env} />{/if} {side.where}</p>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-name">{naming.row ? 'New name' : 'Folder name'}</label>
        <input id="{uid}-name" class="lr-input lr-input--mono" bind:value={name} spellcheck="false" autocomplete="off" maxlength={255} required />
      </div>
      {#if nameError}<p class="lr-field__error" role="alert">{nameError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={() => (naming = null)}>Cancel</Button>
        <Button type="submit" variant={danger} disabled={busy}>{naming.row ? 'Rename' : 'Make folder'}</Button>
      </div>
    </form>
  </Dialog>
{/if}

{#if deleting}
  <Dialog title="Delete {names(deleting)} on {side.label}?" onClose={() => (deleting = null)}>
    <p class="lr-dialog__body">{#if host}<EnvironmentTag environment={env} />{/if} {side.where}</p>
    <ul class="lr-dialog__list">
      {#each deleting.slice(0, 20) as r (r)}<li class="lr-dialog__value">{r.name}{r.kind === 'dir' ? '/' : ''}</li>{/each}
      {#if deleting.length > 20}<li>and {deleting.length - 20} more</li>{/if}
    </ul>
    {#if folders > 0}
      <p class="lr-dialog__notice">{folders === 1 ? 'The folder is deleted with everything in it.' : `The ${folders} folders are deleted with everything in them.`}</p>
    {/if}
    <p class="lr-dialog__body">This cannot be undone.</p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (deleting = null)}>Cancel</Button>
      <Button variant="danger" onclick={confirmDelete}>Delete {names(deleting)}</Button>
    </div>
  </Dialog>
{/if}

{#if modes}
  <Dialog title="Permissions of {names(modes)}" onClose={() => (modes = null)}>
    <form class="lr-dialog__form" onsubmit={submitModes}>
      <p class="lr-dialog__body"><EnvironmentTag environment={env} /> {side.where}</p>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-mode">Mode (octal)</label>
        <input id="{uid}-mode" class="lr-input lr-input--mono" bind:value={octal} inputmode="numeric" maxlength={4} autocomplete="off" />
        <p class="lr-field__help">{bits === null ? 'Three or four digits from 0 to 7, such as 644.' : `Owner, group, others: ${letters(bits)}`}</p>
      </div>
      {#if modeError}<p class="lr-field__error" role="alert">{modeError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={() => (modes = null)}>Cancel</Button>
        <Button type="submit" variant={danger} disabled={bits === null || busy}>Set permissions</Button>
      </div>
    </form>
  </Dialog>
{/if}

<style>
  .side {
    display: flex;
    flex-direction: column;
    flex: 1 1 0;
    min-width: 0;
    /* The tools and a few rows: in a short window the sides scroll as a whole. */
    min-height: 26rem;
  }

  .side.dropping {
    outline: 2px dashed var(--accent);
    outline-offset: -2px;
  }

  .title,
  .bar,
  .failed {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: var(--space-1) var(--space-3);
  }

  .name {
    overflow-wrap: anywhere;
    min-width: 0;
  }

  .muted,
  .state {
    color: var(--ink-200);
  }

  .state {
    margin-left: auto;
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

  .where {
    overflow-wrap: anywhere;
  }

  .check {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
  }

  .crumbs {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-1);
    padding: 0 var(--space-3) var(--space-1);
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

  .crumb:focus-visible,
  .entry:focus-visible,
  tbody tr:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .crumb[aria-current] {
    text-decoration: none;
    font-weight: 600;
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
    min-height: 10rem;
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

  /* A selected row (the tint of the design system) also has a bar and bold
     text, so it is told apart by more than colour. */
  tbody tr[aria-selected='true'] td:first-child {
    box-shadow: inset 4px 0 0 var(--accent-text);
  }

  tbody tr[aria-selected='true'] .name-cell {
    font-weight: 600;
  }

  tbody tr[aria-selected='true'] .entry {
    font-weight: 600;
  }

  .chosen {
    min-width: 0;
    overflow-wrap: anywhere;
    color: var(--ink-100);
  }
</style>
