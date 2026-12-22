<!--
  The organization tree, following the WAI-ARIA tree pattern: one tab stop,
  arrows to move, open and close, Home and End, type-ahead on names, F2 to
  rename, Delete to delete and Ctrl+Shift+M to move. Enter or a double click
  on a host selects it and opens its connection, as does a single click where
  the user's settings say so (R0.10); otherwise a click and Space only select. A row's
  actions are in its menu: the "…" button, right-click, or Shift+F10 and the
  context menu key.
  Where hosts can be chosen for editing together (R0.10), Ctrl or Cmd click
  and Ctrl+Space toggle one, Shift click, Shift+Space and Shift+Up or Down
  choose a range, and Escape clears the choice.
  Folders and hosts drag onto folders, hosts onto Unfiled and folders onto
  the tree's free space (the top level); hosts also drag onto a terminal
  pane's edge. Every host shows its environment and, when it has a BMC,
  its Redfish status (T5.2a).
-->
<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import Clock from '@lucide/svelte/icons/clock';
  import Star from '@lucide/svelte/icons/star';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import Ellipsis from '@lucide/svelte/icons/ellipsis';
  import Monitor from '@lucide/svelte/icons/monitor';
  import FolderClosed from '@lucide/svelte/icons/folder';
  import FolderOpen from '@lucide/svelte/icons/folder-open';
  import Inbox from '@lucide/svelte/icons/inbox';
  import ListFilter from '@lucide/svelte/icons/list-filter';
  import { tick } from 'svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import StatusIndicator from '../components/StatusIndicator.svelte';
  import HostIcon from './HostIcon.svelte';
  import type { HostStatus } from '../redfish/summary';
  import type { Chosen } from './chosen.svelte';
  import type { Row, TreeModel } from './tree-model.svelte';

  interface Props {
    model: TreeModel;
    /** The key of the selected row, or null. */
    selected: string | null;
    onSelect: (row: Row) => void;
    /** A host was opened (Enter, a double click or, with openOnClick, a click); it is selected already. */
    onOpen?: (row: Row) => void;
    /** A single click opens a host (the hostClick setting); else it takes a double click. */
    openOnClick?: boolean;
    /** Whether a row has a menu of actions. */
    hasMenu?: (row: Row) => boolean;
    /** Opens a row's menu at a point; right: x is the menu's right edge. */
    onMenu?: (row: Row, at: { x: number; y: number; right?: boolean }) => void;
    /** Whether a host's row has its own BMC button: a click on the row opens something else. */
    hasPanelButton?: (row: Row) => boolean;
    onOpenPanel?: (row: Row) => void;
    onRename?: (row: Row) => void;
    onDelete?: (row: Row) => void;
    /** Starts a keyboard move of the row. */
    onMove?: (row: Row) => void;
    /** Moves the row to a folder ID, or null for the top level or outside any folder. */
    onDrop?: (row: Row, dest: string | null) => void;
    /** A host drag starts (the host) or ends (null), for terminal panes to take. */
    onDragHost?: (host: { id: string; name: string } | null) => void;
    /** A host's Redfish status, or null when it has no BMC in the status list (T5.2a). */
    status?: (hostId: string) => HostStatus | null;
    /** The hosts chosen for editing together; absent for a role that cannot edit. */
    chosen?: Chosen;
  }

  let { model, selected, onSelect, onOpen, hasMenu, onMenu, hasPanelButton, onOpenPanel, onRename, onDelete, onMove, onDrop, onDragHost, status, chosen, openOnClick = false }: Props =
    $props();

  /** The row being dragged, and the key of the drop target under it ('' for the top level). */
  let dragging = $state<Row | null>(null);
  let dropKey = $state<string | null>(null);

  let focusKey = $state<string | null>(null);
  let root = $state<HTMLDivElement>();
  const uid = $props.id();

  const rows = $derived(model.rows);
  /** The row that holds the tab stop: the focused one, else the selected one, else the first. */
  const current = $derived(
    rows.find((r) => r.key === focusKey) ?? rows.find((r) => r.key === selected) ?? rows[0],
  );

  const selectable = (r: Row) => r.kind !== 'status' && r.kind !== 'more';
  const rowId = (r: Row) => `${uid}-${r.key}`;
  const deepLevel = 12;

  async function focusRow(r: Row | undefined) {
    if (!r) return;
    focusKey = r.key;
    await tick();
    root?.querySelector<HTMLElement>(`[data-key="${CSS.escape(r.key)}"]`)?.focus();
  }

  /** Selects a row, and with open connects a host; or runs a list row. */
  function activate(r: Row, open: boolean) {
    if (r.kind === 'more') void model.loadHosts(r.group!, true);
    else if (r.kind === 'status' && r.failed) void model.loadHosts(r.group!);
    else if (selectable(r) && !greyed(r)) {
      onSelect(r);
      if (open && r.kind === 'host') onOpen?.(r);
    }
  }

  /** The ID a row stands for when hosts can be chosen. */
  const hostId = (r: Row | undefined) => (chosen && r?.kind === 'host' ? r.host!.id : null);
  const hostOrder = () => rows.flatMap((r) => (r.kind === 'host' ? [r.host!.id] : []));

  /** A first choice takes the selected host along, as in a file list. */
  function withSelected() {
    const id = hostId(rows.find((r) => r.key === selected));
    if (id && chosen!.size === 0) chosen!.add(id);
    return id;
  }

  /** Toggles a host, or with range chooses up to it. */
  function choose(r: Row, range: boolean) {
    const id = hostId(r)!;
    const from = hostId(rows.find((x) => x.key === selected));
    if (range) chosen!.range(hostOrder(), id, from);
    else if (chosen!.size === 0 && from && from !== id) {
      withSelected();
      chosen!.toggle(id);
    } else chosen!.toggle(id);
  }

  function click(event: MouseEvent, r: Row) {
    focusKey = r.key;
    if (hostId(r) && (event.ctrlKey || event.metaKey || event.shiftKey)) {
      choose(r, event.shiftKey);
      return;
    }
    if (r.expandable) model.setExpanded(r.key, !r.expanded);
    // One open per double click: its first click where a click opens, else
    // its second. A click with a modifier key only selects.
    const opens = openOnClick ? event.detail <= 1 : event.detail === 2;
    activate(r, opens && !event.ctrlKey && !event.metaKey && !event.shiftKey);
  }

  const menuOf = (r: Row) => !!onMenu && !greyed(r) && (hasMenu?.(r) ?? false);

  /** Opens the row's menu under the row (keyboard) or at the pointer. */
  function openMenu(r: Row, at: { x: number; y: number; right?: boolean }) {
    focusKey = r.key;
    root?.querySelector<HTMLElement>(`[data-key="${CSS.escape(r.key)}"]`)?.focus();
    onMenu?.(r, at);
  }

  function under(el: Element) {
    const box = el.getBoundingClientRect();
    return { x: box.right, y: box.bottom, right: true };
  }

  function contextMenu(event: MouseEvent, r: Row) {
    if (!menuOf(r)) return;
    event.preventDefault();
    // The context menu key and Shift+F10 also arrive here, without a pointer.
    openMenu(r, event.clientX || event.clientY ? { x: event.clientX, y: event.clientY } : under(event.currentTarget as Element));
  }

  /** A row button's click is its own: the row is neither selected nor opened. */
  function button(event: MouseEvent, run: () => void) {
    event.stopPropagation();
    run();
  }

  function typeAhead(r: Row, ch: string) {
    const i = rows.indexOf(r);
    const order = [...rows.slice(i + 1), ...rows.slice(0, i + 1)];
    return order.find((x) => selectable(x) && x.label.toLowerCase().startsWith(ch));
  }

  /** A folder above a scoped member's grants: shown as the way down, nothing more (T10.1). */
  const greyed = (r: Row) => !!r.folder?.ancestorOnly;
  const movable = (r: Row) => (r.kind === 'folder' || r.kind === 'host') && !greyed(r);

  /** The folder ID a row takes drops for, null for Unfiled, undefined for none. */
  function destOf(target: Row | null, r: Row): string | null | undefined {
    if (!target) return r.kind === 'folder' ? null : undefined;
    if (target.kind === 'folder') return target.folder!.id;
    if (target.kind === 'unfiled' && r.kind === 'host') return null;
    return undefined;
  }

  const draggable = (r: Row) => (!!onDrop && movable(r)) || (!!onDragHost && r.kind === 'host' && !!r.host);

  function dragStart(event: DragEvent, r: Row) {
    if (!draggable(r)) return;
    const moves = !!onDrop && movable(r);
    const opens = !!onDragHost && r.kind === 'host' && !!r.host;
    if (moves) dragging = r;
    if (opens) onDragHost?.({ id: r.host!.id, name: r.host!.name });
    if (event.dataTransfer) {
      event.dataTransfer.effectAllowed = moves && opens ? 'copyMove' : moves ? 'move' : 'copy';
      // A private type with no value: the row's name never leaves the app.
      event.dataTransfer.setData('application/x-lumarack-row', '');
    }
  }

  function dragEnd() {
    dragging = null;
    dropKey = null;
    onDragHost?.(null);
  }

  /** A drag over a row (target) or over the tree's free space (null). */
  function dragOver(event: DragEvent, target: Row | null) {
    if (!target && event.target !== root) return;
    event.stopPropagation();
    const r = dragging;
    const dest = r ? destOf(target, r) : undefined;
    if (!r || dest === undefined || !model.canMove(r, dest)) {
      dropKey = null;
      return;
    }
    event.preventDefault();
    if (event.dataTransfer) event.dataTransfer.dropEffect = 'move';
    dropKey = target?.key ?? '';
  }

  function drop(event: DragEvent, target: Row | null) {
    if (!target && event.target !== root) return;
    event.preventDefault();
    event.stopPropagation();
    const r = dragging;
    dragEnd();
    const dest = r ? destOf(target, r) : undefined;
    if (r && dest !== undefined && model.canMove(r, dest)) onDrop?.(r, dest);
  }

  function keydown(event: KeyboardEvent) {
    // A row button that kept focus after a click answers its own keys.
    if (event.target instanceof HTMLButtonElement) return;
    const r = current;
    if (r && onMove && movable(r) && event.ctrlKey && event.shiftKey && event.key.toLowerCase() === 'm') {
      event.preventDefault();
      onMove(r);
      return;
    }
    if (r && (event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')) && menuOf(r)) {
      event.preventDefault();
      const el = root?.querySelector(`[data-key="${CSS.escape(r.key)}"]`);
      if (el) openMenu(r, under(el));
      return;
    }
    if (r && hostId(r) && event.key === ' ' && (event.ctrlKey || event.shiftKey) && !event.altKey && !event.metaKey) {
      event.preventDefault();
      choose(r, event.shiftKey);
      return;
    }
    if (!r || event.altKey || event.ctrlKey || event.metaKey) return;
    const i = rows.indexOf(r);
    if (chosen && event.shiftKey && (event.key === 'ArrowDown' || event.key === 'ArrowUp')) {
      event.preventDefault();
      const next = rows[i + (event.key === 'ArrowDown' ? 1 : -1)];
      if (hostId(r) && hostId(next)) chosen.range(hostOrder(), hostId(next)!, hostId(r));
      void focusRow(next);
      return;
    }
    if (chosen && chosen.size > 0 && event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      chosen.clear();
      return;
    }
    let handled = true;
    switch (event.key) {
      case 'ArrowDown':
        void focusRow(rows[i + 1]);
        break;
      case 'ArrowUp':
        void focusRow(rows[i - 1]);
        break;
      case 'Home':
        void focusRow(rows[0]);
        break;
      case 'End':
        void focusRow(rows[rows.length - 1]);
        break;
      case 'ArrowRight':
        if (r.expandable && !r.expanded) model.setExpanded(r.key, true);
        else if (r.expanded && rows[i + 1]?.parentKey === r.key) void focusRow(rows[i + 1]);
        break;
      case 'ArrowLeft':
        if (r.expanded) model.setExpanded(r.key, false);
        else void focusRow(rows.find((x) => x.key === r.parentKey));
        break;
      case 'Enter':
        activate(r, !event.repeat);
        break;
      case ' ':
        activate(r, false);
        break;
      case 'F2':
        if (onRename && movable(r)) onRename(r);
        else handled = false;
        break;
      case 'Delete':
        if (onDelete && movable(r)) onDelete(r);
        else handled = false;
        break;
      default:
        if (event.key.length === 1 && event.key.trim()) void focusRow(typeAhead(r, event.key.toLowerCase()));
        else handled = false;
    }
    if (handled) event.preventDefault();
  }
</script>

<!-- Keys are handled once for the whole tree; each row is focusable. -->
<div
  bind:this={root}
  class="lr-tree"
  class:lr-tree--drop={dropKey === ''}
  role="tree"
  aria-label="Folders and hosts"
  tabindex="-1"
  onkeydown={keydown}
  ondragover={(e) => dragOver(e, null)}
  ondrop={(e) => drop(e, null)}
>
  {#each rows as r (r.key)}
    <!-- The tree handles the keys of every row (keydown above). -->
    <!-- svelte-ignore a11y_click_events_have_key_events -->
    <div
      id={rowId(r)}
      data-key={r.key}
      class="lr-tree__item"
      class:lr-tree__item--status={r.kind === 'status'}
      class:lr-tree__item--chosen={!!hostId(r) && chosen!.has(hostId(r)!)}
      aria-checked={hostId(r) && chosen!.size > 0 ? chosen!.has(hostId(r)!) : undefined}
      class:lr-tree__item--failed={r.failed}
      class:lr-tree__item--more={r.kind === 'more'}
      class:lr-tree__item--deep={r.level >= deepLevel}
      class:lr-tree__item--drop={dropKey === r.key}
      class:lr-tree__item--ancestor={greyed(r)}
      draggable={draggable(r) ? 'true' : undefined}
      role="treeitem"
      tabindex={r.key === current?.key ? 0 : -1}
      aria-level={r.level}
      aria-posinset={r.posinset}
      aria-setsize={r.setsize}
      aria-expanded={r.expandable ? r.expanded : undefined}
      aria-selected={selectable(r) && !greyed(r) ? r.key === selected : undefined}
      aria-disabled={greyed(r) ? 'true' : undefined}
      aria-labelledby="{rowId(r)}-name"
      aria-keyshortcuts={menuOf(r) ? 'Shift+F10' : undefined}
      onclick={(e) => click(e, r)}
      oncontextmenu={(e) => contextMenu(e, r)}
      onfocus={() => (focusKey = r.key)}
      ondragstart={(e) => dragStart(e, r)}
      ondragend={dragEnd}
      ondragover={(e) => dragOver(e, r)}
      ondrop={(e) => drop(e, r)}
    >
      <span class="lr-tree__twisty" aria-hidden="true">
        {#if r.expandable}
          {#if r.expanded}<ChevronDown />{:else}<ChevronRight />{/if}
        {:else if hostId(r) && chosen!.has(hostId(r)!)}<Check />{/if}
      </span>
      {#if r.kind !== 'status' && r.kind !== 'more'}
        <span class="lr-tree__icon" aria-hidden="true">
          {#if r.kind === 'host'}<HostIcon icon={r.host?.icon} detected={r.host?.detectedIcon} />
          {:else if r.kind === 'favorites'}<Star />
          {:else if r.kind === 'recent'}<Clock />
          {:else if r.kind === 'unfiled'}<Inbox />
          {:else if r.kind === 'smart' || r.kind === 'smart-root'}<ListFilter />
          {:else if r.expanded}<FolderOpen />
          {:else}<FolderClosed />{/if}
        </span>
      {/if}
      <!-- The row's accessible name: its buttons are not part of it. -->
      <span class="lr-tree__main" id="{rowId(r)}-name">
        <span class="lr-tree__label" class:lr-tree__label--host={r.kind === 'host'} title={r.label}>{r.label}</span>
        {#if greyed(r)}<span class="lr-visually-hidden">(no access to this folder itself)</span>{/if}
        {#if r.host}
          {@const st = status?.(r.host.id)}
          {#if st}<StatusIndicator status={st} />{/if}
          <EnvironmentTag environment={r.host.environment} />
        {/if}
      </span>
      {#if r.host && onOpenPanel && hasPanelButton?.(r)}
        <button type="button" class="lr-tree__action" tabindex="-1" aria-label="Open BMC panel of {r.label}" title="Open BMC panel" onclick={(e) => button(e, () => onOpenPanel(r))}>
          <Monitor aria-hidden="true" />
        </button>
      {/if}
      {#if menuOf(r)}
        <button type="button" class="lr-tree__action" tabindex="-1" aria-haspopup="menu" aria-label="Actions for {r.label}" title="Actions (Shift+F10)" onclick={(e) => button(e, () => openMenu(r, under(e.currentTarget as Element)))}>
          <Ellipsis aria-hidden="true" />
        </button>
      {/if}
    </div>
  {/each}
</div>
