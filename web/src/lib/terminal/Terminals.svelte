<!--
  The middle pane's terminal tabs and the panes they are split into. Every
  tab shows its hosts, the environment words and the top edge of its most
  critical environment; every pane repeats its own host, word and edge.
  A tab with a Telnet pane marks it beside its environments, "Telnet,
  unencrypted" in full (T9.7); serial (T10.5b2), VNC, local (R0.11) and
  recorded terminals have short marks too. The row is a TabStrip. Each tab,
  close control and divider is a real button. Hidden tabs keep
  their terminals running. A one-pane tab dragged onto a pane edge moves
  there still connected; a host dragged from the tree opens there.
-->
<script lang="ts">
  import Radio from '@lucide/svelte/icons/radio';
  import FolderOpen from '@lucide/svelte/icons/folder-open';
  import Undo2 from '@lucide/svelte/icons/undo-2';
  import Wrench from '@lucide/svelte/icons/wrench';
  import ServerToolsPane from '../servertools/ServerToolsPane.svelte';
  import { untrack, type Snippet } from 'svelte';
  import TabStrip from '../tabstrip/TabStrip.svelte';
  import type { TabEntry } from '../tabstrip/entries';
  import RecordingMark from '../components/RecordingMark.svelte';
  import TabMark from '../components/TabMark.svelte';
  import AppWindow from '@lucide/svelte/icons/app-window';
  import Cable from '@lucide/svelte/icons/cable';
  import Monitor from '@lucide/svelte/icons/monitor';
  import ScreenShare from '@lucide/svelte/icons/screen-share';
  import TriangleAlert from '@lucide/svelte/icons/triangle-alert';
  import X from '@lucide/svelte/icons/x';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Menu, { type MenuItem } from '../components/Menu.svelte';
  import MenuButton from '../components/MenuButton.svelte';
  import Plus from '@lucide/svelte/icons/plus';
  import Copy from '@lucide/svelte/icons/copy';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Columns2 from '@lucide/svelte/icons/columns-2';
  import Rows2 from '@lucide/svelte/icons/rows-2';
  import ListX from '@lucide/svelte/icons/list-x';
  import ExternalLink from '@lucide/svelte/icons/external-link';
  import Ungroup from '@lucide/svelte/icons/ungroup';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import HostIcon from '../workspace/HostIcon.svelte';
  import type { Environment } from '../types';
  import { boxVars } from './box';
  import BroadcastBar from './BroadcastBar.svelte';
  import BroadcastPicker from './BroadcastPicker.svelte';
  import { getUserSettings, UserSettings } from '../settings/store.svelte';
  import EmptyPane from './EmptyPane.svelte';
  import PaneHostPicker from './PaneHostPicker.svelte';
  import type { PaneHosts } from './pane-hosts';
  import Maximize from '@lucide/svelte/icons/maximize';
  import Minimize from '@lucide/svelte/icons/minimize';
  import PictureInPicture from '@lucide/svelte/icons/picture-in-picture-2';
  import { WindowFullscreen } from './fullscreen.svelte';
  import { maxRatio, maxTabLabel, minRatio, paneIds, place, type Box, type Divider, type Edge, type Pane, type TerminalTab, type TerminalTabs } from './tabs.svelte';
  import FilesPane from './FilesPane.svelte';
  import type { TerminalSession } from './session.svelte';
  import StatsBar from './StatsBar.svelte';
  import { loadPrefs, savePrefs, type BarPrefs } from './stats';
  import TerminalPane from './TerminalPane.svelte';
  import type { OwnTab } from './OwnTabButtons.svelte';
  import RdpPane from '../remote/RdpPane.svelte';
  import VncPane from '../remote/VncPane.svelte';

  interface Props {
    tabs: TerminalTabs;
    /** False while another page or the fleet view covers the terminals. */
    shown?: boolean;
    isShortcut: (e: KeyboardEvent) => boolean;
    onShowHostKey: (pane: Pane) => void;
    /** Opens a terminal on the pane's host at its edge; absent where panes do not split. */
    onSplit?: (pane: Pane, edge: Edge) => void;
    /** A host being dragged from the tree, if any. */
    dragHost?: { id: string; name: string } | null;
    /** Opens the dragged host at the edge of a pane. */
    onDropHost?: (host: { id: string; name: string }, at: number, edge: Edge) => void;
    /**
     * Moves panes to another window (T9.2b): out of the main window, or
     * back from a pop-out. Offered on a tab or pane only when can() says so.
     */
    move?: { kind: 'out' | 'back'; can: (ids: number[]) => boolean; run: (ids: number[]) => void };
    /** A pane's terminal moved to another window. */
    onMoved?: (pane: Pane) => void;
    /** rbac grants run_fleet in the workspace (T9.4): "Broadcast to…" is offered. */
    canBroadcast?: boolean;
    /**
     * Reconnects (or connects) a Telnet pane through the prod confirmation
     * (T9.7); without it a Telnet pane offers no reconnect at all.
     */
    onReconnectTelnet?: (pane: Pane) => void;
    /**
     * Reconnects a serial pane (T10.5b2): the workspace lists the ports
     * again (their IDs change), checks the tie and asks on prod; without it
     * a serial pane offers no reconnect at all.
     */
    onReconnectSerial?: (pane: Pane) => void;
    /** Opens a local terminal again (R0.11), after reading the shells; only on a click. */
    onReconnectLocal?: (pane: Pane) => void;
    /**
     * The shells of this computer (R0.11), for the empty pane fill; absent on
     * the web and while local terminals are off.
     */
    localItems?: (fill: number) => MenuItem[];
    /** What the plus button after the tabs offers (R0.12); absent where no tab can be opened. */
    newTabItems?: () => MenuItem[];
    /** Opens the same targets again in a new tab, through the checks of a normal open. */
    onDuplicate?: (tab: number) => void;
    /** Opens an RDP pane's target in this computer's own client (R0.19D); absent in pop-out windows. */
    onRdpClient?: (pane: Pane) => void;
    /** Moves a VNC or RDP pane to another window, where it waits disconnected (R0.11). */
    onVncWindow?: (pane: Pane) => void;
    /** Opens the server tools of a terminal pane's host (R0.15); absent in pop-out windows. */
    onTools?: (pane: Pane) => void;
    /** Opens the host page of a pane's host (R0.16); absent in pop-out windows and on the page itself. */
    onHostPage?: (pane: Pane) => void;
    /** Only these tabs are on show (a host page); the others stay connected, unseen. */
    only?: (tab: TerminalTab) => boolean;
    /** The hosts a new pane can open on; absent where none can be chosen. */
    hosts?: PaneHosts;
    /** More buttons for the terminal area's toolbar. */
    tools?: Snippet;
    /** A host's chosen and detected icons, where the screen knows them. */
    iconOf?: (hostId: string) => { icon?: string; detectedIcon?: string } | undefined;
    /** Explains text selected in a pane with the assistant (R0.12); absent while it is off. */
    onExplain?: (pane: Pane, text: string) => void;
  }

  let { shown = true, tabs, isShortcut, onShowHostKey, onSplit, dragHost = null, onDropHost, move, onMoved, canBroadcast = false, onReconnectTelnet, onReconnectSerial, onReconnectLocal, localItems, newTabItems, onDuplicate, onVncWindow, onRdpClient, onTools, onHostPage, only, hosts, tools, iconOf, onExplain }: Props =
    $props();

  /** A Telnet pane never reconnects on its own: the workspace asks first on prod (T9.7). */
  function reconnect(p: Pane) {
    if (p.kind === 'telnet') onReconnectTelnet?.(p);
    else if (p.kind === 'serial') onReconnectSerial?.(p);
    else if (p.kind === 'local') onReconnectLocal?.(p);
    else tabs.reconnect(p.id);
  }

  const broadcast = $derived(tabs.broadcast);
  const recorder = $derived(tabs.recorder);
  /** The connected terminal panes of this window: what a group can hold. */
  const connected = $derived(tabs.panes.filter((p) => p.kind === 'terminal' && sessions.get(p.id)?.phase === 'connected'));
  /** Connected local terminals (R0.11): a group takes one only when the user picks it. */
  const connectedLocals = $derived(tabs.panes.filter((p) => p.kind === 'local' && sessions.get(p.id)?.phase === 'connected'));
  const elevatedOf = (p: Pane) => !!(sessions.get(p.id)?.elevated || p.local?.elevated);
  /** MultiExec (T9.4) with the front tab's connected terminals chosen; the picker keeps every safeguard. */
  function startMultiExec() {
    const here = new Set(front ? paneIds(front.layout) : []);
    broadcast.pick(connected.filter((p) => here.has(p.id)).map((p) => p.id));
  }

  /** The empty pane that is choosing its host. */
  let filling = $state<number | null>(null);
  async function fill(hostId: string) {
    const pane = filling;
    filling = null;
    if (pane === null) return;
    tabs.notice = '';
    const target = await hosts!.target(hostId);
    if (typeof target === 'string') tabs.notice = target;
    else tabs.fill(pane, target);
  }

  const screenMode = new WindowFullscreen();
  $effect(() => screenMode.watch());

  // The maximized pane follows the focus within its tab, and ends with its tab or pane.
  $effect(() => {
    const id = tabs.maximized;
    if (id === null) return;
    const tab = tabs.tabOf(id);
    if (!tab || tab.id !== tabs.active) tabs.maximized = null;
    else if (tab.focused !== id) tabs.maximized = tab.focused;
  });
  // Everything else is hidden, never removed, while a pane fills the window.
  $effect(() => {
    if (!shown || tabs.maximized === null) return;
    document.body.dataset.maximized = '';
    return () => delete document.body.dataset.maximized;
  });

  // A group whose panes all closed ends.
  $effect(() => {
    const b = broadcast;
    if (b.id !== null && b.members.every((id) => !tabs.pane(id))) untrack(() => b.stop());
  });

  let area = $state<HTMLDivElement>();
  /** The one-pane tab being dragged, and the pane edge under the pointer. */
  let dragTab = $state<number | null>(null);
  let dropAt = $state<{ pane: number; edge: Edge } | null>(null);
  /** Panes whose terminal the server records (T8.D3). */
  let recorded = $state<number[]>([]);
  function setRecorded(id: number, on: boolean) {
    const has = recorded.includes(id);
    if (on && !has) recorded = [...recorded, id];
    else if (!on && has) recorded = recorded.filter((r) => r !== id);
  }

  /** Each terminal pane's session, kept by the tabs (T9.1 bar, T9.2b moves). */
  const sessions = $derived(tabs.sessions);
  function setSession(id: number, s: TerminalSession | null) {
    if (s) tabs.sessions.set(id, s);
    else tabs.sessions.delete(id);
  }

  /**
   * The bar's switch and place: the user's settings (R0.10), else what this
   * device last chose. Never workspace data.
   */
  const settings = getUserSettings() ?? new UserSettings(null);
  let device = $state<BarPrefs>(loadPrefs());
  const prefs = $derived<BarPrefs>({ on: settings.values.statsBar ?? device.on, place: settings.values.statsPlacement ?? device.place });
  function setPrefs(p: BarPrefs) {
    device = p;
    savePrefs(p);
    void settings.update({ statsBar: p.on, statsPlacement: p.place });
  }
  let pageVisible = $state(typeof document === 'undefined' || document.visibilityState !== 'hidden');
  $effect(() => {
    const on = () => (pageVisible = document.visibilityState !== 'hidden');
    document.addEventListener('visibilitychange', on);
    return () => document.removeEventListener('visibilitychange', on);
  });

  /** The front tab's focused terminal pane: the one the bar follows. */
  const statsPane = $derived.by(() => {
    if (!front) return null;
    const panes = tabs.panesOf(front).filter((p) => p.kind === 'terminal');
    return panes.find((p) => p.id === front.focused) ?? (panes.length === 1 ? panes[0] : null);
  });

  // Statistics run only for the focused pane, while the bar is on and the
  // page visible; every other terminal is told off.
  $effect(() => {
    const target = prefs.on && pageVisible && shown ? (statsPane?.id ?? null) : null;
    const all = [...sessions];
    // A session sends its switch once it connects; only the target and the
    // set of sessions are this effect's to follow.
    untrack(() => {
      for (const [id, s] of all) s.setStats(id === target);
    });
  });

  /** The open tab menu, and the tab being renamed (R0.12). */
  let tabMenu = $state<{ tab: number; name: string; items: MenuItem[]; at: { x: number; y: number } } | null>(null);
  let renaming = $state<{ tab: number; names: string; label: string } | null>(null);

  /** A pop-out keeps its arrangement, and a maximized pane covers the tabs. */
  const offersOwnTab = (t: TerminalTab) => move?.kind !== 'back' && tabs.maximized === null && paneIds(t.layout).length > 1;
  /** "Move to own tab" and "Unsplit all" for a pane's header. */
  const ownTab = (p: Pane, t: TerminalTab): OwnTab | undefined =>
    offersOwnTab(t)
      ? {
          moveBlocked: tabs.moveOutBlocked(p.id),
          unsplitBlocked: tabs.unsplitBlocked(t.id),
          moveOut: () => tabs.movePaneOut(p.id),
          unsplit: () => tabs.unsplit(t.id),
        }
      : undefined;

  const canMoveTab = (t: TerminalTab) => !!move && tabs.panesOf(t).every((p) => p.kind === 'terminal') && move.can(paneIds(t.layout));

  function tabItems(t: TerminalTab): MenuItem[] {
    const out: MenuItem[] = [];
    // A serial port opens only once, so there is nothing to copy of one.
    if (onDuplicate && tabs.panesOf(t).some((p) => p.kind !== 'serial' && p.kind !== 'empty')) {
      out.push({ id: 'duplicate', label: 'Duplicate tab', icon: Copy, run: () => onDuplicate(t.id) });
    }
    out.push({ id: 'rename', label: 'Rename tab…', icon: Pencil, run: () => (renaming = { tab: t.id, names: namesOf(t), label: t.label ?? '' }) });
    const p = tabs.pane(t.focused);
    const dir = p?.kind === 'terminal' ? tabs.dirs.get(p.id) : undefined;
    if (p && dir) {
      const { workspace, hostId, hostName, environment, endpointId, endpoint } = p;
      out.push({
        id: 'files-here',
        label: 'Open Files here',
        icon: FolderOpen,
        run: () => void tabs.open({ workspace, hostId, hostName, environment, endpointId, endpoint }, 'sftp', { startPath: dir }),
      });
    }
    if (onSplit && p && p.kind !== 'serial' && p.kind !== 'empty' && tabs.canSplit(t)) {
      const split = (edge: Edge) => () => {
        tabs.active = t.id;
        onSplit(p, edge);
      };
      out.push({ id: 'right', label: 'Split right', icon: Columns2, separator: true, run: split('right') });
      out.push({ id: 'down', label: 'Split down', icon: Rows2, run: split('bottom') });
    }
    if (offersOwnTab(t)) {
      const focused = t.focused;
      out.push({ id: 'own-tab', label: 'Move to own tab', icon: ExternalLink, separator: true, run: () => tabs.movePaneOut(focused) });
      out.push({ id: 'unsplit', label: 'Unsplit all', icon: Ungroup, run: () => tabs.unsplit(t.id) });
    }
    if (canMoveTab(t)) {
      out.push({
        id: 'move',
        label: move!.kind === 'out' ? 'Move to new window' : 'Move back',
        icon: move!.kind === 'out' ? PictureInPicture : Undo2,
        run: () => move!.run(paneIds(t.layout)),
      });
    }
    out.push({ id: 'close', label: 'Close', icon: X, separator: true, run: () => tabs.close(t.id) });
    if (listed.length > 1) out.push({ id: 'others', label: 'Close other tabs', icon: ListX, run: () => tabs.closeOthers(t.id, listed) });
    return out;
  }

  function openTabMenu(t: TerminalTab, el: HTMLElement, at?: { x: number; y: number }) {
    el.focus();
    const box = el.getBoundingClientRect();
    tabMenu = { tab: t.id, name: t.label ?? namesOf(t), items: tabItems(t), at: at ?? { x: box.left, y: box.bottom } };
  }

  /** Right-click; the Menu key and Shift+F10 arrive without a pointer. */
  function tabContext(e: MouseEvent, t: TerminalTab) {
    e.preventDefault();
    openTabMenu(t, e.currentTarget as HTMLElement, e.clientX || e.clientY ? { x: e.clientX, y: e.clientY } : undefined);
  }

  function tabKeys(e: KeyboardEvent, t: TerminalTab) {
    if (e.key !== 'ContextMenu' && !(e.shiftKey && e.key === 'F10')) return;
    e.preventDefault();
    openTabMenu(t, e.currentTarget as HTMLElement);
  }

  function rename(e: SubmitEvent) {
    e.preventDefault();
    if (renaming) tabs.rename(renaming.tab, renaming.label);
    renaming = null;
  }

  const order: (Environment | null)[] = ['prod', 'staging', 'lab', null];
  /** A tab's distinct environments, most critical first. */
  const envsOf = (t: TerminalTab) => {
    const present = new Set(tabs.panesOf(t).filter((p) => p.kind !== 'empty' && p.kind !== 'local').map((p) => p.environment));
    return order.filter((e) => present.has(e));
  };
  /** The host of a tab whose panes are all on one, else ''. */
  const oneHost = (t: TerminalTab) => {
    const ids = new Set(tabs.panesOf(t).filter((p) => p.kind !== 'empty').map((p) => p.hostId));
    return ids.size === 1 ? [...ids][0] : '';
  };
  const namesOf = (t: TerminalTab) =>
    [...new Set(tabs.panesOf(t).filter((p) => p.kind !== 'empty').map((p) => p.hostName))].join(', ') || 'Empty pane';

  const listed = $derived(only ? tabs.tabs.filter(only) : tabs.tabs);
  /** The row's tabs for the list of all of them, with the words of their marks. */
  const entries = $derived(
    listed.map((t): TabEntry => {
      const panes = tabs.panesOf(t);
      const kinds = [...new Set(panes.map((p) => ({ sftp: 'Files', tools: 'Server tools', telnet: 'Telnet, unencrypted', serial: 'Serial', vnc: 'VNC', rdp: 'Remote Desktop', local: 'This computer' })[p.kind as string]))];
      const names = t.label ? [namesOf(t)] : [];
      return { id: t.id, label: t.label ?? namesOf(t), environments: envsOf(t), detail: [...names, ...kinds.filter(Boolean)].join(' · ') };
    }),
  );
  const front = $derived(listed.find((t) => t.id === tabs.active));
  const layouts = $derived(new Map(tabs.tabs.map((t) => [t.id, place(t.layout).panes])));
  const dividers = $derived(front ? place(front.layout).dividers : []);

  /** The divider's own box: a line across its split at the ratio. */
  const lineOf = (d: Divider): Box =>
    d.dir === 'row'
      ? { x: d.box.x + d.box.w * d.ratio, y: d.box.y, w: 0, h: d.box.h }
      : { x: d.box.x, y: d.box.y + d.box.h * d.ratio, w: d.box.w, h: 0 };

  function dragTabStart(e: DragEvent, t: TerminalTab) {
    dragTab = t.id;
    if (e.dataTransfer) {
      e.dataTransfer.effectAllowed = 'move';
      // A private type with no value: nothing about the tab leaves the app.
      e.dataTransfer.setData(tabType, '');
    }
  }

  function dragEnd() {
    dragTab = null;
    dropAt = null;
  }

  const hostType = 'application/x-lumarack-row';
  const tabType = 'application/x-lumarack-tab';

  /**
   * What the current drag would do next to pane id: open the dragged host,
   * move the dragged tab, or nothing. Both the app's own drag state and the
   * drag's private type must agree, so a drag from elsewhere never counts.
   */
  function dropKind(e: DragEvent, id: number): 'host' | 'tab' | null {
    const types = Array.from(e.dataTransfer?.types ?? []);
    const dst = tabs.tabOf(id);
    // An empty pane takes a dropped host in its place, even in a full tab.
    if (!tabs.canSplit(dst) && !(tabs.pane(id)?.kind === 'empty' && types.includes(hostType))) return null;
    if (types.includes(tabType)) {
      const src = tabs.tab(dragTab);
      return src && src !== dst && paneIds(src.layout).length === 1 ? 'tab' : null;
    }
    return types.includes(hostType) && dragHost && onDropHost ? 'host' : null;
  }

  /** The edge of el nearest to the pointer; right when it cannot tell. */
  function edgeAt(e: DragEvent, el: HTMLElement): Edge {
    const r = el.getBoundingClientRect();
    const frac = (v: number) => (Number.isFinite(v) ? v : 0.5);
    const fx = frac((e.clientX - r.left) / r.width);
    const fy = frac((e.clientY - r.top) / r.height);
    const d: Record<Edge, number> = { right: 1 - fx, bottom: 1 - fy, left: fx, top: fy };
    return (Object.keys(d) as Edge[]).reduce((a, b) => (d[b] < d[a] ? b : a));
  }

  function dragOver(e: DragEvent, id: number) {
    const kind = dropKind(e, id);
    if (!kind) return;
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = kind === 'host' ? 'copy' : 'move';
    dropAt = { pane: id, edge: edgeAt(e, e.currentTarget as HTMLElement) };
  }

  function dragLeave(e: DragEvent, id: number) {
    if (dropAt?.pane === id && !(e.currentTarget as HTMLElement).contains(e.relatedTarget as Node | null)) dropAt = null;
  }

  function drop(e: DragEvent, id: number) {
    const kind = dropKind(e, id);
    dropAt = null;
    if (!kind) return;
    e.preventDefault();
    const edge = edgeAt(e, e.currentTarget as HTMLElement);
    const host = dragHost;
    const from = dragTab;
    dragEnd();
    if (kind === 'host' && host) onDropHost?.(host, id, edge);
    else if (kind === 'tab' && from !== null) tabs.moveTab(from, id, edge);
  }

  /** Pointer drag on a divider: the ratio follows the pointer inside its split. */
  let resizing: { tab: number; d: Divider } | null = null;

  function resizeStart(e: PointerEvent, d: Divider) {
    if (!front) return;
    // The divider follows the pointer, not the range's own thumb.
    e.preventDefault();
    const el = e.currentTarget as HTMLElement;
    el.focus();
    resizing = { tab: front.id, d };
    el.setPointerCapture?.(e.pointerId);
  }

  function resizeMove(e: PointerEvent) {
    if (!resizing || !area) return;
    const r = area.getBoundingClientRect();
    const { box, dir } = resizing.d;
    const ratio =
      dir === 'row'
        ? (e.clientX - r.left - box.x * r.width) / (box.w * r.width)
        : (e.clientY - r.top - box.y * r.height) / (box.h * r.height);
    if (Number.isFinite(ratio)) tabs.resize(resizing.tab, resizing.d.path, ratio);
  }

  /** Arrows move a divider by 5%, Home and End to its limits. */
  function resizeKey(e: KeyboardEvent, d: Divider) {
    if (!front || e.altKey || e.ctrlKey || e.metaKey) return;
    const [less, more] = d.dir === 'row' ? ['ArrowLeft', 'ArrowRight'] : ['ArrowUp', 'ArrowDown'];
    const next =
      e.key === less ? d.ratio - 0.05 : e.key === more ? d.ratio + 0.05 : e.key === 'Home' ? minRatio : e.key === 'End' ? maxRatio : null;
    if (next === null) return;
    e.preventDefault();
    tabs.resize(front.id, d.path, next);
  }
</script>

<div class="terminals">
  <div class="tools lr-toolbar" role="group" aria-label="Terminal tools">
    {#if canBroadcast}
      <Button
        variant="ghost"
        disabled={connected.length === 0}
        disabledReason="Connect a terminal first: MultiExec types into connected terminals."
        title="Type once into several terminals"
        onclick={startMultiExec}
      >
        {#snippet icon()}<Radio />{/snippet}<span class="lr-toolbar__text">MultiExec…</span>
      </Button>
    {/if}
    {@render tools?.()}
    {#if screenMode.supported}
      <span class="push"></span>
      {@render screenButton()}
      {#if screenMode.active && !screenMode.escapeStays}
        <span class="small" role="status">Escape leaves full screen in this browser.</span>
      {/if}
    {/if}
  </div>
  <div class="strip">
  <TabStrip label="Terminals" {entries} active={tabs.active} onPick={(id) => (tabs.active = id)}>
    {#each listed as t (t.id)}
      {@const current = t.id === tabs.active}
      {@const envs = envsOf(t)}
      {@const names = namesOf(t)}
      {@const single = paneIds(t.layout).length === 1}
      {@const locals = tabs.panesOf(t).filter((p) => p.kind === 'local')}
      <li class="lr-tab lr-tab--{envs[0] ?? 'none'}" class:current class:local={locals.length > 0 && !envs.some((e) => e !== null)}>
        <button
          type="button"
          class="pick"
          data-tab={t.id}
          aria-current={current ? 'true' : undefined}
          title={(single ? `${names} (${locals.length ? 'this computer' : tabs.panesOf(t)[0]?.endpoint})` : names) +
            (tabs.dirs.has(t.focused) ? `\nDirectory: ${tabs.dirs.get(t.focused)}` : '')}
          aria-keyshortcuts="Shift+F10"
          oncontextmenu={(e) => tabContext(e, t)}
          onkeydown={(e) => tabKeys(e, t)}
          draggable={single ? 'true' : undefined}
          onclick={() => (tabs.active = t.id)}
          ondragstart={(e) => dragTabStart(e, t)}
          ondragend={dragEnd}
        >
          {#if tabs.panesOf(t).some((p) => p.kind === 'sftp')}
            <FolderOpen size={16} aria-hidden="true" /><span class="lr-visually-hidden">Files:</span>
          {/if}
          {#if tabs.panesOf(t).some((p) => p.kind === 'tools')}
            <Wrench size={16} aria-hidden="true" /><span class="lr-visually-hidden">Server tools:</span>
          {/if}
          {#if oneHost(t)}
            {@const marks = iconOf?.(oneHost(t))}
            <HostIcon icon={marks?.icon} detected={marks?.detectedIcon} />
          {/if}
          {#if t.label}<span class="name">{t.label}</span>{/if}
          <span class="name" class:sub={t.label}>{names}</span>
          {#each envs as env (env)}
            <EnvironmentTag environment={env} letter />
          {/each}
          {#if tabs.panesOf(t).some((p) => p.kind === 'telnet')}
            <TabMark icon={TriangleAlert} name="Telnet, unencrypted" short="Telnet" warn />
          {/if}
          {#if tabs.panesOf(t).some((p) => p.kind === 'serial')}
            <TabMark icon={Cable} name="Serial" />
          {/if}
          {#if tabs.panesOf(t).some((p) => p.kind === 'vnc')}
            <TabMark icon={ScreenShare} name="VNC" />
          {/if}
          {#if tabs.panesOf(t).some((p) => p.kind === 'rdp')}
            <TabMark icon={AppWindow} name="Remote Desktop" short="RDP" />
          {/if}
          {#if locals.length}
            <TabMark icon={Monitor} name="This computer" short="Local" />
            {#if locals.some(elevatedOf)}<Badge status="warn" label="Administrator" />{/if}
          {/if}
          {#if tabs.panesOf(t).some((p) => recorded.includes(p.id))}
            <RecordingMark />
          {/if}
        </button>
        {#if canBroadcast && tabs.panesOf(t).some((p) => p.kind === 'terminal')}
          <button
            type="button"
            class="close extra"
            aria-label="Broadcast to…: {names}"
            title="Broadcast to the terminals of this tab"
            onclick={() => broadcast.pick(tabs.panesOf(t).filter((p) => p.kind === 'terminal').map((p) => p.id))}
          >
            <Radio size={16} aria-hidden="true" />
          </button>
        {/if}
        {#if move && canMoveTab(t)}
          <button
            type="button"
            class="close extra"
            aria-label="{move.kind === 'out' ? 'Move to new window' : 'Move back'}: {names}"
            title={move.kind === 'out' ? 'Move to new window' : 'Move back to the main window'}
            onclick={() => move.run(paneIds(t.layout))}
          >
            {#if move.kind === 'out'}<PictureInPicture size={16} aria-hidden="true" />{:else}<Undo2 size={16} aria-hidden="true" />{/if}
          </button>
        {/if}
        <button
          type="button"
          class="close"
          aria-label="Close {single ? ({ sftp: 'files', vnc: 'screen', rdp: 'screen', tools: 'server tools' } as Record<string, string>)[tabs.panesOf(t)[0]?.kind ?? ''] ?? 'terminal' : 'panes'} on {names}"
          title="Close"
          onclick={() => tabs.close(t.id)}
        >
          <X size={16} aria-hidden="true" />
        </button>
      </li>
    {/each}
  {#snippet after()}
    {#if newTabItems}
      <MenuButton label="New tab" variant="ghost" iconOnly items={newTabItems}>
        {#snippet icon()}<Plus />{/snippet}
      </MenuButton>
    {/if}
  {/snippet}
  </TabStrip>
  </div>
  {#if tabs.notice}
    <p class="notice small" role="alert">{tabs.notice}</p>
  {/if}
  {#if recorder.pane !== null}
    <div class="recordbar">
      <span class="dot" aria-hidden="true"></span>
      <span role="status">Recording a macro in {tabs.pane(recorder.pane)?.hostName}</span>
      <span class="small">{recorder.count} line{recorder.count === 1 ? '' : 's'} so far. Only what the screen shows is recorded.</span>
      <Button variant="primary" onclick={() => recorder.stop()}>Stop recording</Button>
      <Button onclick={() => recorder.cancel()}>Cancel</Button>
    </div>
  {:else if recorder.notice}
    <p class="notice small" role="status">{recorder.notice}</p>
  {/if}
  {#if broadcast.id !== null}
    <BroadcastBar {broadcast} pane={(id) => tabs.pane(id)} />
  {/if}
  {#if tabs.tabs.length > 0 && prefs.place === 'top'}
    {@render bar()}
  {/if}
  <div class="area" bind:this={area}>
    <!-- Panes render from one flat list, so a split or a move never remounts a terminal. -->
    {#each tabs.panes as p (p.id)}
      {@const tab = tabs.tabOf(p.id)}
      {@const box = layouts.get(tab?.id ?? -1)?.get(p.id)}
      {#if tab && box}
        {@const visible = tab.id === front?.id}
        {@const multi = paneIds(tab.layout).length > 1}
        <div
          class="slot"
          class:hidden={!visible}
          class:max={tabs.maximized === p.id}
          role="presentation"
          {@attach boxVars(box)}
          onfocusin={() => (tab.focused = p.id)}
          ondragover={(e) => dragOver(e, p.id)}
          ondragleave={(e) => dragLeave(e, p.id)}
          ondrop={(e) => drop(e, p.id)}
        >
          {#if tabs.maximized === p.id && p.kind !== 'rdp'}
            <div class="maxbar">{@render exits()}</div>
          {/if}
          {#if p.kind === 'empty'}
            <EmptyPane
              onChoose={hosts ? () => (filling = p.id) : undefined}
              onClose={() => tabs.closePane(p.id)}
              localItems={localItems ? () => localItems(p.id) : undefined}
            />
          {:else if p.kind === 'sftp'}
          {#key p.generation}
            <FilesPane
              pane={p}
              {visible}
              focused={multi && tab.focused === p.id}
              onSplit={onSplit && tabs.canSplit(tab) ? (edge) => onSplit(p, edge) : undefined}
              onClose={multi ? () => tabs.closePane(p.id) : undefined}
              ownTab={ownTab(p, tab)}
              onShowHostKey={() => onShowHostKey(p)}
              onReconnect={() => tabs.reconnect(p.id)}
              {hosts}
            />
          {/key}
          {:else if p.kind === 'tools'}
          {#key p.generation}
            <ServerToolsPane
              pane={p}
              visible={visible && shown && pageVisible && (tabs.maximized === null || tabs.maximized === p.id)}
              focused={multi && tab.focused === p.id}
              onSplit={onSplit && tabs.canSplit(tab) ? (edge) => onSplit(p, edge) : undefined}
              onClose={multi ? () => tabs.closePane(p.id) : undefined}
              ownTab={ownTab(p, tab)}
              onShowHostKey={() => onShowHostKey(p)}
              onHostPage={onHostPage ? () => onHostPage(p) : undefined}
            />
          {/key}
          {:else if p.kind === 'rdp'}
          {#key p.generation}
            <RdpPane
              pane={p}
              {visible}
              focused={multi && tab.focused === p.id}
              focusAsk={tab.focused === p.id ? tabs.focusAsks : 0}
              {isShortcut}
              onSplit={onSplit && tabs.canSplit(tab) ? (edge) => onSplit(p, edge) : undefined}
              onClose={multi ? () => tabs.closePane(p.id) : undefined}
              ownTab={ownTab(p, tab)}
              onReconnect={() => tabs.reconnect(p.id)}
              onShowHostKey={() => onShowHostKey(p)}
              exits={tabs.maximized === p.id ? exits : undefined}
              onMaximize={tabs.maximized === p.id ? undefined : () => ((tab.focused = p.id), (tabs.maximized = p.id), tabs.focusAsks++)}
              onNewWindow={onVncWindow ? () => onVncWindow(p) : undefined}
              onClient={onRdpClient ? () => onRdpClient(p) : undefined}
            />
          {/key}
          {:else if p.kind === 'vnc'}
          {#key p.generation}
            <VncPane
              pane={p}
              {visible}
              focused={multi && tab.focused === p.id}
              focusAsk={tab.focused === p.id ? tabs.focusAsks : 0}
              {isShortcut}
              onSplit={onSplit && tabs.canSplit(tab) ? (edge) => onSplit(p, edge) : undefined}
              onClose={multi ? () => tabs.closePane(p.id) : undefined}
              ownTab={ownTab(p, tab)}
              onReconnect={() => tabs.reconnect(p.id)}
              onShowHostKey={() => onShowHostKey(p)}
              onMaximize={tabs.maximized === p.id ? undefined : () => ((tab.focused = p.id), (tabs.maximized = p.id), tabs.focusAsks++)}
              onNewWindow={onVncWindow ? () => onVncWindow(p) : undefined}
            />
          {/key}
          {:else}
          {#key p.generation}
            <TerminalPane
              pane={p}
              {visible}
              focused={multi && tab.focused === p.id}
              focusAsk={tab.focused === p.id ? tabs.focusAsks : 0}
              {isShortcut}
              onSplit={onSplit && tabs.canSplit(tab) ? (edge) => onSplit(p, edge) : undefined}
              onClose={multi ? () => tabs.closePane(p.id) : undefined}
              ownTab={ownTab(p, tab)}
              takeTicket={() => tabs.takeTicket(p.id)}
              onMove={move && multi && p.kind === 'terminal' && move.can([p.id]) ? () => move.run([p.id]) : undefined}
              moveKind={move?.kind}
              onMoved={() => onMoved?.(p)}
              onRecording={(on) => setRecorded(p.id, on)}
              onReconnect={() => reconnect(p)}
              onShowHostKey={() => onShowHostKey(p)}
              onSession={(s) => setSession(p.id, s)}
              onDirectory={(dir) => (dir === null ? tabs.dirs.delete(p.id) : tabs.dirs.set(p.id, dir))}
              onInserter={(f) => (f ? tabs.inserters.set(p.id, f) : tabs.inserters.delete(p.id))}
              broadcastMode={broadcast.modeOf(p.id)}
              onBroadcast={canBroadcast && p.kind === 'terminal' ? () => broadcast.pick([p.id]) : undefined}
              onTyped={p.kind === 'terminal' || p.kind === 'local' ? (d) => broadcast.mirror(p.id, d) : undefined}
              onMaximize={tabs.maximized === p.id ? undefined : () => ((tab.focused = p.id), (tabs.maximized = p.id), tabs.focusAsks++)}
              recorder={tabs.recorder}
              onExplain={onExplain ? (text) => onExplain(p, text) : undefined}
              onTools={onTools && p.kind === 'terminal' ? () => onTools(p) : undefined}
              onHostPage={onHostPage && p.kind === 'terminal' ? () => onHostPage(p) : undefined}
            />
          {/key}
          {/if}
          {#if dropAt?.pane === p.id}
            <div class="drop drop--{dropAt.edge}" aria-hidden="true"></div>
          {/if}
        </div>
      {/if}
    {/each}
    {#each dividers as d (`${front?.id}:${d.path}`)}
      <!-- A range input: a real control that assistive technology reads as a slider. -->
      <input
        type="range"
        class="divider divider--{d.dir}"
        aria-label={d.dir === 'row' ? 'Resize panes side by side' : 'Resize panes above and below'}
        aria-orientation={d.dir === 'row' ? 'horizontal' : 'vertical'}
        min={minRatio * 100}
        max={maxRatio * 100}
        step="5"
        value={Math.round(d.ratio * 100)}
        {@attach boxVars(lineOf(d))}
        oninput={(e) => front && tabs.resize(front.id, d.path, Number(e.currentTarget.value) / 100)}
        onkeydown={(e) => resizeKey(e, d)}
        onpointerdown={(e) => resizeStart(e, d)}
        onmousedown={(e) => e.preventDefault()}
        onpointermove={resizeMove}
        onpointerup={() => (resizing = null)}
        onpointercancel={() => (resizing = null)}
      />
    {/each}
  </div>
  {#if tabs.tabs.length > 0 && prefs.place === 'bottom'}
    {@render bar()}
  {/if}
</div>

{#if filling !== null && hosts}
  <PaneHostPicker {hosts} onApply={(id) => void fill(id)} onClose={() => (filling = null)} />
{/if}

{#if tabMenu}
  {#key tabMenu}
    <Menu label="Actions for tab {tabMenu.name}" items={tabMenu.items} at={tabMenu.at} onClose={() => (tabMenu = null)} />
  {/key}
{/if}

{#if renaming}
  <Dialog title="Rename tab {renaming.names}" onClose={() => (renaming = null)}>
    <form class="lr-dialog__form" onsubmit={rename}>
      <Input label="Tab name" name="tab-name" autocomplete="off" maxlength={maxTabLabel} bind:value={renaming.label} />
      <p class="lr-dialog__body">Only this window shows it, beside the host's name. Leave it empty to remove it.</p>
      <div class="lr-dialog__actions">
        <Button onclick={() => (renaming = null)}>Cancel</Button>
        <Button type="submit" variant="primary">Rename</Button>
      </div>
    </form>
  </Dialog>
{/if}

{#if broadcast.picking !== null}
  <BroadcastPicker
    panes={connected}
    locals={connectedLocals}
    chosen={broadcast.picking}
    onStart={(ids, ws, prodTyped) => broadcast.start(ids, ws, prodTyped)}
    onClose={() => (broadcast.picking = null)}
  />
{/if}

{#snippet exits()}
  <Button onclick={() => ((tabs.maximized = null), tabs.focusAsks++)} title="Exit full screen (Alt+Shift+F)">
    {#snippet icon()}<Minimize />{/snippet}Exit full screen
  </Button>
  {#if screenMode.active}{@render screenButton()}{/if}
{/snippet}

{#snippet screenButton()}
  <Button variant="ghost" title={screenMode.active ? 'Exit window full screen' : 'Full screen window'} onclick={() => void screenMode.toggle()}>
    {#snippet icon()}{#if screenMode.active}<Minimize />{:else}<Maximize />{/if}{/snippet}
    <span class="lr-toolbar__text">{screenMode.active ? 'Exit window full screen' : 'Full screen window'}</span>
  </Button>
{/snippet}

{#snippet bar()}
  <StatsBar
    pane={statsPane}
    session={statsPane ? (sessions.get(statsPane.id) ?? null) : null}
    on={prefs.on}
    place={prefs.place}
    onToggle={() => setPrefs({ ...prefs, on: !prefs.on })}
    onPlace={() => setPrefs({ ...prefs, place: prefs.place === 'bottom' ? 'top' : 'bottom' })}
  />
{/snippet}


<style>
  .terminals {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
    min-height: 0;
  }

  .tools {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-1);
    padding: 0 var(--space-2);
    background: var(--bg-100);
  }

  .tools:not(:empty) {
    padding-block: var(--space-1);
    border-bottom: 1px solid var(--border-100);
  }

  .recordbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
    padding: var(--space-1) var(--space-3);
    background: var(--bg-200);
    color: var(--ink-100);
    border-left: 4px solid var(--status-crit);
  }

  .dot {
    width: var(--space-3);
    height: var(--space-3);
    border-radius: var(--radius-full);
    background: var(--status-crit);
  }

  /* The tabs, then the plus button right after the last one. */
  .strip {
    display: flex;
    align-items: center;
    gap: var(--space-1);
    padding: var(--space-2) var(--space-2) 0;
    background: var(--bg-000);
    border-bottom: 1px solid var(--border-100);
  }

  .sub {
    color: var(--ink-200);
  }

  .lr-tab {
    gap: var(--space-1);
    padding: 0 var(--space-1) 0 0;
    background: var(--bg-000);
  }

  /* The active tab: the panel surface and the amber marker below. */
  .lr-tab.current {
    background: var(--bg-100);
    border-bottom: 2px solid var(--accent);
  }

  .pick,
  .close {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    border: none;
    background: none;
    color: inherit;
    font: inherit;
    cursor: pointer;
    border-radius: var(--radius-md);
  }

  .pick {
    padding: var(--space-2) var(--space-1) var(--space-2) var(--space-3);
  }

  .close {
    padding: var(--space-1);
    color: var(--ink-200);
  }

  .close:hover {
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .pick:focus-visible,
  .close:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  /* A tab of this computer only (R0.11): a neutral edge, no environment colour. */
  .lr-tab.local {
    box-shadow: inset 0 3px 0 var(--ink-100);
  }

  .notice {
    margin: 0;
    padding: var(--space-2) var(--space-3);
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .area {
    position: relative;
    flex: 1;
    min-height: 0;
  }

  /* Boxes are fractions of the area, set by boxVars through the CSSOM. */
  .slot {
    position: absolute;
    left: calc(var(--x) * 100%);
    top: calc(var(--y) * 100%);
    width: calc(var(--w) * 100%);
    height: calc(var(--h) * 100%);
    display: flex;
    min-width: 0;
    box-shadow: inset 0 0 0 1px var(--border-100);
  }

  .slot.hidden {
    display: none;
  }

  /* A maximized pane covers the window; the rest stays mounted, unseen. */
  :global(body[data-maximized] .topbar),
  :global(body[data-maximized] .workspace),
  :global(body[data-maximized] .popout) {
    visibility: hidden;
  }

  .slot.max {
    visibility: visible;
    position: fixed;
    left: 0;
    top: 0;
    width: 100%;
    height: 100%;
    z-index: 5;
    flex-direction: column;
    background: var(--bg-000);
  }

  .maxbar {
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: var(--space-2);
    padding: var(--space-1) var(--space-2);
    background: var(--bg-100);
    color: var(--ink-100);
  }

  .push {
    margin-left: auto;
  }

  /* Where a dropped terminal goes: the half of the pane at that edge. */
  .drop {
    position: absolute;
    pointer-events: none;
    background: var(--accent-subtle);
    outline: 2px dashed var(--accent);
    outline-offset: -2px;
  }

  .drop--left,
  .drop--right {
    top: 0;
    bottom: 0;
    width: 50%;
  }

  .drop--top,
  .drop--bottom {
    left: 0;
    right: 0;
    height: 50%;
  }

  .drop--left,
  .drop--top {
    left: 0;
    top: 0;
  }

  .drop--right {
    right: 0;
  }

  .drop--bottom {
    bottom: 0;
  }

  /* A divider: a thin hit area centred on the line between two panes. */
  .divider {
    position: absolute;
    z-index: 1;
    margin: 0;
    padding: 0;
    border: none;
    background: none;
    appearance: none;
    --hit: var(--space-2);
  }

  /* No thumb or track: the whole hit area is the divider. */
  .divider::-webkit-slider-thumb {
    appearance: none;
    width: 0;
    height: 0;
  }

  .divider::-moz-range-thumb {
    width: 0;
    height: 0;
    border: none;
  }

  .divider--row {
    left: calc(var(--x) * 100% - var(--hit) / 2);
    top: calc(var(--y) * 100%);
    width: var(--hit);
    height: calc(var(--h) * 100%);
    cursor: col-resize;
  }

  .divider--column {
    left: calc(var(--x) * 100%);
    top: calc(var(--y) * 100% - var(--hit) / 2);
    width: calc(var(--w) * 100%);
    height: var(--hit);
    cursor: row-resize;
  }

  .divider:hover,
  .divider:focus-visible {
    background: var(--border-200);
  }

  .divider:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }
</style>
