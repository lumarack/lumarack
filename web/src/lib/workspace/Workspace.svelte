<!--
  The workspace: on the left a workspace picker, Add and Tools, a find field
  and the organization tree, in a pane that can be resized; the tab area in
  the middle; and the selection's detail on the right. Opening a host (Enter,
  a double click, or a click if the settings say so) connects it. Controls a role cannot use are hidden; the
  server still decides every write.
-->
<script lang="ts">
  import LoginDialog from '../credentials/LoginDialog.svelte';
  import { setChangeLogin, type ChangeLogin } from '../credentials/change-login';
  import { teamId } from '../team/team';
  import EmptyState from '../components/EmptyState.svelte';
  import { pages } from '../pages';
  import Server from '@lucide/svelte/icons/server';
  import FolderPlus from '@lucide/svelte/icons/folder-plus';
  import Upload from '@lucide/svelte/icons/upload';
  import Download from '@lucide/svelte/icons/download';
  import BookOpen from '@lucide/svelte/icons/book-open';
  import Cable from '@lucide/svelte/icons/cable';
  import Eye from '@lucide/svelte/icons/eye';
  import Terminal from '@lucide/svelte/icons/terminal';
  import FolderOpen from '@lucide/svelte/icons/folder-open';
  import Monitor from '@lucide/svelte/icons/monitor';
  import Star from '@lucide/svelte/icons/star';
  import StarOff from '@lucide/svelte/icons/star-off';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Copy from '@lucide/svelte/icons/copy';
  import FolderInput from '@lucide/svelte/icons/folder-input';
  import SquareCheck from '@lucide/svelte/icons/square-check';
  import Trash from '@lucide/svelte/icons/trash';
  import Unplug from '@lucide/svelte/icons/unplug';
  import Columns2 from '@lucide/svelte/icons/columns-2';
  import ListChecks from '@lucide/svelte/icons/list-checks';
  import KeyRound from '@lucide/svelte/icons/key-round';
  import Radar from '@lucide/svelte/icons/radar';
  import Radio from '@lucide/svelte/icons/radio';
  import Send from '@lucide/svelte/icons/send';
  import Moon from '@lucide/svelte/icons/moon';
  import Sun from '@lucide/svelte/icons/sun';
  import LogOut from '@lucide/svelte/icons/log-out';
  import Lock from '@lucide/svelte/icons/lock';
  import ArrowLeftRight from '@lucide/svelte/icons/arrow-left-right';
  import PanelBottom from '@lucide/svelte/icons/panel-bottom';
  import { goto, pushState, replaceState } from '$app/navigation';
  import { onDestroy, onMount, tick, untrack } from 'svelte';
  import Plus from '@lucide/svelte/icons/plus';
  import Wrench from '@lucide/svelte/icons/wrench';
  import X from '@lucide/svelte/icons/x';
  import SquareTerminal from '@lucide/svelte/icons/square-terminal';
  import ExportDialog from '../importexport/ExportDialog.svelte';
  import HostKeysDialog from '../importexport/HostKeysDialog.svelte';
  import ImportDialog from '../importexport/ImportDialog.svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import Menu, { type MenuItem } from '../components/Menu.svelte';
  import MenuButton from '../components/MenuButton.svelte';
  import { dialogShown, question } from '../components/question';
  import FirstWorkspace from './FirstWorkspace.svelte';
  import HostFinder from './HostFinder.svelte';
  import { byHostName } from '../sort';
  import PaneSeparator from './PaneSeparator.svelte';
  import { getShell, storeCollapsed, otherScheme, storedCollapsed, themeSwitchLabel, toggleTheme, type PaneSide } from '../shell';
  import { SvelteMap } from 'svelte/reactivity';
  import {
    canEdit,
    createFolder,
    deleteFolder,
    getHost,
    getBmcActions,
    getTelnetPolicy,
    fleetLimit,
    listHosts,
    subtreeHosts,
    deleteHost,
    duplicateHost,
    listWorkspaces,
    moveFolder,
    moveHost,
    renameFolder,
    resolvedSettings,
    renameHost,
    telnetAddr,
    type Endpoint,
    type Folder,
    type Host,
    type SmartFolder,
    type TelnetMode,
    type TelnetTarget,
    type Workspace,
  } from './api';
  import Detail, { type HostForm } from './Detail.svelte';
  import { inheritedChanges, sameChanges, type Moved, type MoveStep } from './move';
  import MoveDialog from './MoveDialog.svelte';
  import BulkBar from './BulkBar.svelte';
  import BulkEditDialog from './BulkEditDialog.svelte';
  import { Chosen } from './chosen.svelte';
  import NewHostDialog from './NewHostDialog.svelte';
  import type { BulkAction, BulkHost, CreatedHost } from './api';
  import Palette from './Palette.svelte';
  import { blankTab, openDirect, openPanel } from './panel';
  import PanelDialog from './PanelDialog.svelte';
  import TelnetConfirm from './TelnetConfirm.svelte';
  import SerialConfirm from '../serial/SerialConfirm.svelte';
  import RdpDialog from '../remote/RdpDialog.svelte';
  import { isPanelKind, isRemoteKind } from '../remote/remote';
  import ScreenShare from '@lucide/svelte/icons/screen-share';
  import AppWindow from '@lucide/svelte/icons/app-window';
  import SerialPicker from '../serial/SerialPicker.svelte';
  import { getSerialPrefs, listPorts, tieState, type PickHost, type SerialChoice } from '../serial/serial';
  import { disabledText, goneText, lastShell, listShells, localPane, noteShell, shellsLastFirst, type LocalShell, type LocalShells } from '../local/local';
  import type { Action } from './palette-search.svelte';
  import Tree from './Tree.svelte';
  import LayoutDashboard from '@lucide/svelte/icons/layout-dashboard';
  import { HostPages, isTabSection, mixed, owned, shows, type HostPage, type HostTarget, type Section } from '../hostpage/host-pages.svelte';
  import HostChoice from '../hostpage/HostChoice.svelte';
  import HostHeader from '../hostpage/HostHeader.svelte';
  import HostNav from '../hostpage/HostNav.svelte';
  import HostPageBody from '../hostpage/HostPageBody.svelte';
  import OpenHosts from '../hostpage/OpenHosts.svelte';
  import Activity from '@lucide/svelte/icons/activity';
  import type { FleetSource } from '../redfish/fleet';
  import Fleet from '../redfish/Fleet.svelte';
  import { RedfishStatus } from '../redfish/status.svelte';
  import { TerminalTabs, type Edge, type Pane, type PaneKind, type RestoreTarget, type TerminalTab, type TerminalTarget } from '../terminal/tabs.svelte';
  import Terminals from '../terminal/Terminals.svelte';
  import OtherWindows from '../terminal/OtherWindows.svelte';
  import { sessionTabs } from '../terminal/last-session';
  import { Recovery } from '../terminal/recovery.svelte';
  import RecoveryOffer from '../terminal/RecoveryOffer.svelte';
  import type { HostOption, PaneHosts } from '../terminal/pane-hosts';
  import { canMove, DesktopWindows, MainWindows } from '../terminal/moves.svelte';
  import LayoutBar from '../terminal/LayoutBar.svelte';
  import { SavedLayouts } from '../terminal/saved-layouts.svelte';
  import type { Environment } from '../types';
  import ButtonBar from '../macros/ButtonBar.svelte';
  import { handOff, handOffRunbook } from '../macros/handoff';
  import AssistantDialog from '../assistant/AssistantDialog.svelte';
  import SetupHint from '../assistant/SetupHint.svelte';
  import { assistantEnabled } from '../assistant/api';
  import Sparkles from '@lucide/svelte/icons/sparkles';
  import { isSnippet, linesOf, shortcutOf, type Macro } from '../macros/macro';
  import Macros from '../macros/Macros.svelte';
  import SendDialog from '../macros/SendDialog.svelte';
  import TotpNotice from '../totp/Notice.svelte';
  import { MacroStore } from '../macros/store.svelte';
  import type { SendTargets } from '../macros/targets';
  import { getUserSettings, UserSettings } from '../settings/store.svelte';
  import Braces from '@lucide/svelte/icons/braces';
  import CircleDot from '@lucide/svelte/icons/circle-dot';
  import History from '@lucide/svelte/icons/history';
  import Search from '@lucide/svelte/icons/search';
  import { folderKey, hostKey, smartKey, smartRootKey, TreeModel, unfiledKey, type Row } from './tree-model.svelte';

  type Edit =
    | { mode: 'new-folder'; parent: string | null }
    | { mode: 'new-host'; parent: string | null }
    | { mode: 'rename'; row: Row }
    | { mode: 'delete'; row: Row };

  interface Props {
    /**
     * Whether this screen is on show. It stays mounted while the user is on
     * another page, hidden, so that terminals, files panes, MultiExec and
     * pop-out links stay as they were; it must then leave the URL and the
     * keyboard alone.
     */
    active?: boolean;
  }
  let { active = true }: Props = $props();

  const api = getApi();
  const shell = getShell();
  /** The user's settings (R0.10); the defaults outside the app shell. */
  const settings = getUserSettings() ?? new UserSettings(null);
  /** The desktop app opens BMC panels in the default browser (T8.D2). */
  const desktop = shell?.desktop?.() ?? false;

  let workspaces = $state<Workspace[]>([]);
  let current = $state<Workspace | null>(null);
  let model = $state<TreeModel | null>(null);
  let phase = $state<'loading' | 'failed' | 'ready'>('loading');
  let loadError = $state('');
  let treeError = $state('');
  let selected = $state<Row | null>(null);
  /** The open workspace's Redfish status list, read from the server's cache (T5.2a). */
  let redfish = $state<RedfishStatus | null>(null);
  /** The fleet status table shown in the centre pane over the tabs (T5.2b); null shows the tabs. */
  let fleet = $state<FleetSource | null>(null);
  /** Set when the screen goes away, so a late open() starts no status store. */
  let destroyed = false;
  /** The tree being loaded; an older one that answers late is dropped. */
  let opening: TreeModel | null = null;

  let edit = $state<Edit | null>(null);
  /** The open host pages (R0.16); while one is on show, it takes the place of the tree, the tabs and the detail. */
  const hostPages = new HostPages(api);
  const hostPage = $derived(hostPages.page);
  /** What is on screen of them: one page, or two side by side (R0.18). */
  const shownPages = $derived(hostPages.shown);
  const side = $derived(shownPages.length > 1);
  /** The host page shows the window's tabs of its host: its terminals or its files. */
  const pageTabs = $derived(!!hostPage && isTabSection(hostPage.section));
  /** The page whose dialog asks for the sudo password: one host at a time. */
  let askingSudo = $state<number | null>(null);
  /** The dialog that chooses a host to open, or one to show beside this page. */
  let choosingHost = $state<'open' | 'beside' | null>(null);

  /** The host just created or duplicated, for its next steps; cleared on dismiss. */
  let created = $state<(CreatedHost & { copyOf?: string; skippedProfiles?: boolean; skippedJumpHost?: boolean }) | null>(null);
  let name = $state('');
  let editError = $state('');
  let busy = $state(false);

  /** A move in progress, and why the last one failed (shown next to the tree). */
  let moving = $state<{ row: Row; step: MoveStep } | null>(null);
  let moveBusy = $state(false);
  let moveError = $state('');
  let moveAlert = $state<HTMLParagraphElement>();
  let duplicating = $state(false);

  /** Which side panes are hidden, remembered on this device (R0.10). */
  let hidden = $state({ tree: storedCollapsed('tree'), detail: storedCollapsed('detail') });
  function hide(side: PaneSide, collapsed: boolean) {
    hidden[side] = collapsed;
    storeCollapsed(side, collapsed);
  }
  /** Something in the detail panel is about to be shown: it must be on screen. */
  const showDetail = () => hide('detail', false);

  /** The hosts chosen for editing together (R0.10), and the dialog with them. */
  const chosen = new Chosen();
  let bulk = $state<string[] | null>(null);
  function editChosen() {
    if (chosen.size > 0) bulk = [...chosen.ids];
  }

  /** After a bulk edit: nothing stays chosen, and the tree and detail are read again. */
  async function bulkApplied(action: BulkAction, results: BulkHost[]) {
    const m = model;
    chosen.clear();
    if (!m) return;
    if (action === 'delete' && results.some((r) => !r.error && r.id === selected?.host?.id)) choose(null);
    await refresh(m);
    if (model !== m) return;
    if (selected?.kind === 'host') selected = m.rows.find((r) => r.key === selected?.key) ?? selected;
    visit++;
  }

  // A refused move may come from a drop deep in a long tree; bring its message into view.
  $effect(() => {
    if (moveError) moveAlert?.scrollIntoView?.({ block: 'nearest' });
  });

  const editable = $derived(!!current && canEdit(current.role));
  /** Operators and admins hold connect; viewers see no terminal action. */
  const canConnect = $derived(!!current && canEdit(current.role));
  const renamable = $derived((selected?.kind === 'folder' && !selected.folder?.ancestorOnly) || selected?.kind === 'host');
  /** The workspace grid, which takes the left pane's width. */
  let grid = $state<HTMLElement>();

  /** The fleet table's source for a selected folder, smart folder or Unfiled; null for anything else. */
  function fleetSourceOf(r: Row | null): FleetSource | null {
    if (r?.kind === 'folder' && r.folder) return { kind: 'folder', id: r.folder.id, name: r.folder.name };
    if (r?.kind === 'smart' && r.smart) return { kind: 'smart', id: r.smart.id, name: r.smart.name };
    if (r?.kind === 'unfiled') return { kind: 'unfiled' };
    return null;
  }
  const selectedFleet = $derived(fleetSourceOf(selected));

  /** Whether rbac grants run_fleet here (T9.3c); the server decides each run. */
  const canRunFleet = $derived(!!current?.runFleet);

  /**
   * Run Command with the tree's selection as its targets (T9.3c): the
   * selected host, a folder's subtree or a smart folder. IDs only; the
   * server resolves the hosts.
   */
  function runCommand(r: Row | null = selected, macro?: { command: string; ref: { id: string; revision: number }; name: string }) {
    const ws = current;
    if (!ws) return;
    // A macro's final text goes in this page's memory, never the URL (T9.5).
    if (macro) handOff({ workspace: ws.id, command: macro.command, macro: macro.ref, name: macro.name });
    const q = new URLSearchParams({ w: ws.id });
    if (r?.kind === 'host' && r.host) q.append('host', r.host.id);
    else if (r?.kind === 'folder' && r.folder) q.set('folder', r.folder.id);
    else if (r?.kind === 'smart' && r.smart) q.set('smart', r.smart.id);
    void goto(`/runs?${q}`);
  }

  function openRunbooks() {
    if (current) void goto(`/runbooks?${new URLSearchParams({ w: current.id })}`);
  }

  /** Whether a dialog is on screen; one on a page behind this one does not count. */
  const dialogOpen = dialogShown;

  /** Leaves the fleet view; focus goes to the active tab, if any. */
  async function backToTabs() {
    fleet = null;
    await tick();
    if (tabs.active !== null) document.querySelector<HTMLElement>(`[data-tab="${tabs.active}"]`)?.focus();
  }

  /**
   * Keeps the workspace and the selected host or folder in the URL (IDs
   * only), so that reload and back keep the selection. A new selection is
   * a history entry; opening a workspace or restoring one replaces it.
   */
  function writeURL(ws: string, row: Row | null, push = false) {
    // On another page the address is that page's.
    if (!active) return;
    const url = new URL(location.href);
    url.searchParams.set('w', ws);
    url.searchParams.delete('host');
    url.searchParams.delete('folder');
    if (row?.kind === 'host' && row.host) url.searchParams.set('host', row.host.id);
    else if (row?.kind === 'folder' && row.folder) url.searchParams.set('folder', row.folder.id);
    if (url.href === location.href) return;
    try {
      if (push) pushState(url, {});
      else replaceState(url, {});
    } catch {
      // Before the router starts; the next selection writes it.
    }
  }

  /** Counts selections; a URL restore that a newer selection overtook is dropped. */
  let selectGen = 0;

  /**
   * The icons of the hosts read so far, for the terminal tabs: tabs outlive
   * the tree they were opened from.
   */
  const icons = new SvelteMap<string, { icon?: string; detectedIcon?: string }>();
  $effect(() => {
    const lists = Object.values(model?.lists ?? {}).map((l) => l.hosts);
    for (const hosts of [...lists, model?.favorites ?? [], model?.recent ?? []]) {
      for (const h of hosts) {
        const marks = { icon: h.icon, detectedIcon: h.detectedIcon };
        const known = untrack(() => icons.get(h.id));
        if (known?.icon !== marks.icon || known?.detectedIcon !== marks.detectedIcon) icons.set(h.id, marks);
      }
    }
  });

  /** Terminal tabs: they outlive selections and workspace switches, not the page. */
  const tabs = new TerminalTabs();
  // The top bar says on other pages that terminals are open.
  $effect(() => shell?.terminalsOpen?.(tabs.panes.filter((p) => p.kind !== 'empty').length));
  onDestroy(() => shell?.terminalsOpen?.(0));
  /**
   * Pop-out windows: browser windows on the web (T9.2b); on the desktop,
   * native windows that Go opens, since the desktop never calls
   * window.open (T9.2c). Panes that come back show at once.
   */
  const windows = desktop ? new DesktopWindows(tabs, api, () => showTabs()) : new MainWindows(tabs, () => showTabs());
  onMount(() => windows?.start());
  /** Saved layouts (T9.2d): restored panes wait disconnected for Connect. */
  const saved = new SavedLayouts(api, tabs, windows, desktop);
  /**
   * The last session (R0.10, T103): saved as panes change, offered at the
   * next start. Only in the app shell, where the user's settings are.
   */
  const recovery = getUserSettings()
    ? new Recovery(api, settings, {
        desktop,
        tabs,
        reconnectTelnet: (p) => void reconnectTelnet(p),
        reconnectSerial: (p) => void reconnectSerial(p),
        openWindows: (w) => void saved.openRecovered(w),
        placements: () => saved.placements(),
      })
    : null;
  onMount(() => void recovery?.check());
  onDestroy(() => recovery?.stop());
  $effect(() => {
    if (!recovery) return;
    const main = sessionTabs(tabs);
    const others = [...(windows?.layouts.sessions ?? [])];
    const touched = tabs.panes.some((p) => p.kind !== 'empty' && !(p.restored === 'layout' && p.disconnected));
    // Turning recovery off deletes what is stored.
    void settings.recover;
    untrack(() => recovery.changed(main, others, touched));
  });
  // A team window moves nothing into another: the webview has no
  // window.open, and Go's own windows are the local app's.
  const popOut = windows && !teamId
    ? { kind: 'out' as const, can: (ids: number[]) => canMove(tabs, ids), run: (ids: number[]) => void windows.popOut(ids) }
    : undefined;
  /**
   * Brings the tabs to the front for a pane of a host. A host page of that
   * host shows them in its own section; any other gives way.
   */
  function showTabs(ws?: string, hostId?: string, kind: PaneKind = 'terminal', endpointId?: string) {
    fleet = null;
    if (!hostPages.page) return;
    const page = shownPages.find((p) => p.workspace === ws && p.hostId === hostId && kind !== 'tools' && p.reaches(kind, endpointId));
    if (page) page.section = kind === 'sftp' ? 'files' : 'terminal';
    else hostPages.leave();
  }

  const inSection = (t: TerminalTab) => !!hostPage && shows(shownPages, tabs, t, hostPage.section);
  const sectionTabs = $derived(pageTabs ? tabs.tabs.filter(inSection) : []);
  // One of the section's own tabs is in front, whichever closed or was in front elsewhere.
  $effect(() => {
    if (!pageTabs) return;
    const mine = sectionTabs;
    const active = tabs.active;
    untrack(() => {
      if (mine.length && !mine.some((t) => t.id === active)) tabs.active = mine[mine.length - 1].id;
    });
  });

  /** A terminal or a files pane on the page's host, through the checks of any other. */
  function openOnPage(page: HostPage, kind: 'ssh' | 'sftp') {
    const h = { id: page.hostId, name: page.hostName, folderId: null, environment: page.environment, endpoints: [] } as unknown as Host;
    void connect(h, { kind, endpointId: page.endpointId });
  }

  /** A terminal or files on the page's host, or on both of two side by side: one tab with a pane for each. */
  function openOnPages(kind: 'ssh' | 'sftp') {
    const pages = shownPages.filter((p) => p.endpointId);
    if (pages.length < 2) {
      if (pages[0]) openOnPage(pages[0], kind);
      return;
    }
    void openBoth(pages, kind);
  }

  async function openBoth(pages: HostPage[], kind: 'ssh' | 'sftp') {
    tabs.notice = '';
    const key = `${pages.map((p) => p.id).join('+')}:${kind}`;
    wanted = key;
    // Each environment as it is now, as for any other open: a host may have become prod.
    const prod = await Promise.all(pages.map((p) => p.tools.prod()));
    if (destroyed || !active || wanted !== key || dialogOpen() || !pages.every((p) => shownPages.includes(p)) || !canConnect) return;
    tabs.openGrid(
      // One that could not be read counts as prod.
      pages.map(({ workspace, hostId, hostName, environment, endpointId, endpoint }, i) => ({
        target: { workspace, hostId, hostName, environment: prod[i] ? 'prod' : environment, endpointId, endpoint },
        kind: kind === 'sftp' ? 'sftp' : 'terminal',
      })),
      2,
    );
    tabs.focusAsks++;
  }

  /** A panel from a host page that may be open for hours: the environment is read now, and unknown counts as prod. */
  async function panelFromPage(page: HostPage, h: Host, e: Endpoint, direct = false) {
    const mine = question();
    const prod = await page.tools.prod();
    if (!destroyed && active && mine() && shownPages.includes(page) && current?.id === page.workspace) requestPanel({ id: h.id, name: page.hostName }, prod ? 'prod' : page.environment, e, direct);
  }

  function goSection(page: HostPage, section: Section) {
    page.section = section;
    askingSudo = null;
    if (isTabSection(section) && !tabs.tabs.some((t) => shows(shownPages, tabs, t, section))) openOnPages(section === 'files' ? 'sftp' : 'ssh');
    void tick().then(() => {
      if (!isTabSection(section)) document.querySelector<HTMLElement>(`[data-host-page="${page.id}"]`)?.focus({ preventScroll: true });
      else tabs.focusAsks++;
    });
  }

  /** What a host's page opens on. The name, address and environment are read now; nothing when they cannot be, or the user moved on. */
  async function pageTarget(h: { id: string; name: string }, endpointId?: string, workspace = current?.id): Promise<HostTarget | undefined> {
    const ws = workspaces.find((w) => w.id === workspace);
    if (!ws || !canEdit(ws.role)) {
      tabs.notice = 'You cannot connect in this workspace.';
      return;
    }
    notice = null;
    tabs.notice = '';
    const key = `${h.id}:page`;
    wanted = key;
    let detail, settings;
    try {
      [detail, settings] = await Promise.all([getHost(api, ws.id, h.id), resolvedSettings(api, ws.id, { host: h.id })]);
    } catch {
      return; // Not a valid ID: no request is sent.
    }
    // The user has moved on, or a dialog is up: a late page must not take its place.
    if (destroyed || !active || wanted !== key || dialogOpen()) return;
    if (!detail.ok || !settings.ok) {
      const failed = !detail.ok ? detail : !settings.ok ? settings : null;
      if (failed) notice = { text: errorText(failed) };
      return;
    }
    const ssh = detail.data.endpoints.filter((e) => e.kind === 'ssh');
    const e = ssh.find((x) => x.id === endpointId) ?? ssh[0];
    noteRecent(ws.id, h.id);
    return {
      workspace: ws.id,
      hostId: h.id,
      hostName: detail.data.host.name,
      environment: (settings.data.environment.value as Environment | null) ?? null,
      endpointId: e?.id ?? '',
      endpoint: e ? addr(e) : '',
    };
  }

  /** Opens a host's page: on the SSH endpoint named, else its first one. */
  async function openHostPage(h: { id: string; name: string }, endpointId?: string, workspace = current?.id) {
    const target = await pageTarget(h, endpointId, workspace);
    if (!target) return;
    fleet = null;
    hostPages.open(target);
  }

  /** Shows a host beside the page on show. The page that was there stays in its place. */
  async function openBeside(h: { id: string; name: string }, page?: HostPage) {
    const left = hostPages.page;
    if (!left) return;
    const open = page && hostPages.list.includes(page) ? page : hostPages.list.find((p) => p !== left && p.workspace === left.workspace && p.hostId === h.id);
    if (open) {
      hostPages.setBeside(left, open);
      return;
    }
    const target = await pageTarget(h, undefined, left.workspace);
    // The page may have been left or closed meanwhile.
    if (!target || hostPages.page !== left || target.hostId === left.hostId) return;
    hostPages.setBeside(left, hostPages.open(target));
  }

  function hostChosen(h: { id: string; name: string }, page?: HostPage) {
    const beside = choosingHost === 'beside';
    choosingHost = null;
    // The dialog is gone first: a page opened behind one would be dropped.
    void tick().then(() => (beside ? openBeside(h, page) : openHostPage(h)));
  }

  // Pages that come to the front: their workspace is the open one, and what
  // sudo changed is read again.
  $effect(() => {
    const pages = shownPages;
    if (!pages.length) return;
    untrack(() => {
      askingSudo = null;
      const page = hostPages.page!;
      for (const p of pages) {
        p.tools.back();
        // The host may have become prod while its page was open.
        void p.tools.prod();
      }
      const ws = workspaces.find((w) => w.id === page.workspace);
      if (ws && current?.id !== ws.id) void open(ws);
      void tick().then(() => document.querySelector<HTMLElement>(`[data-host-page="${page.id}"]`)?.focus({ preventScroll: true }));
    });
  });

  // Two hosts need room for two: with less, one is on show and the other stays open.
  onMount(() => {
    const wide = window.matchMedia?.('(min-width: 68rem)');
    if (!wide) return;
    const look = () => (hostPages.narrow = !wide.matches);
    look();
    wide.addEventListener?.('change', look);
    return () => wide.removeEventListener?.('change', look);
  });

  /** Leaves the host page for the tree, the tabs and the detail. */
  async function allHosts() {
    hostPages.leave();
    askingSudo = null;
    await tick();
    document.querySelector<HTMLElement>('.lr-tree [tabindex="0"]')?.focus();
  }

  // Closing or reloading the window is leaving, too.
  onMount(() => {
    const gone = () => hostPages.forgetSudo();
    window.addEventListener('pagehide', gone);
    return () => {
      window.removeEventListener('pagehide', gone);
      gone();
    };
  });

  /** A pane's terminal now runs in a pop-out: the pane goes, and the page says where it went. */
  function paneMoved(p: Pane) {
    tabs.closePane(p.id);
    tabs.notice = `The terminal on ${p.hostName} moved to another window.`;
  }
  /** The selected host's SSH endpoints and resolved environment, from its detail panel. */
  let ssh = $state<{ hostId: string; endpoints: Endpoint[]; environment: Environment | null } | null>(null);
  /** An endpoint whose host key the detail panel shows and focuses. */
  let focusEndpoint = $state<string | null>(null);

  const selectedSsh = $derived(
    selected?.kind === 'host' && ssh && ssh.hostId === selected.host?.id ? ssh.endpoints.filter((e) => e.kind === 'ssh') : [],
  );
  /** The selected host's BMC and HTTPS endpoints, whose panels open in a new tab. */
  const selectedPanels = $derived(
    selected?.kind === 'host' && ssh && ssh.hostId === selected.host?.id ? ssh.endpoints.filter((e) => isPanelKind(e.kind)) : [],
  );
  /** Its VNC and RDP endpoints (R0.11). */
  const selectedRemote = $derived(
    selected?.kind === 'host' && ssh && ssh.hostId === selected.host?.id ? ssh.endpoints.filter((e) => isRemoteKind(e.kind)) : [],
  );
  /** The Remote Desktop dialog (R0.11). */
  let rdp = $state<{ ws: string; hostId: string; endpointId: string } | null>(null);
  function openRdp(hostId: string, endpointId: string) {
    if (current && canConnect) rdp = { ws: current.id, hostId, endpointId };
  }
  /** A VNC or Remote Desktop pane, or the dialog of this computer's own client when that is the setting (R0.19D). */
  function openRemote(h: { id: string; name: string }, environment: Environment | null, e: Endpoint) {
    if (e.kind === 'rdp' && settings.rdpOpen === 'client') openRdp(h.id, e.id);
    else if (isRemoteKind(e.kind)) openTerminal(h, environment, e, e.kind);
  }
  /** A VNC or RDP screen cannot move: it closes here and opens, disconnected, in another window. */
  async function vncWindow(p: Pane) {
    const saved = [{ root: { pane: { host: p.hostId, endpoint: p.endpointId, kind: p.kind === 'rdp' ? ('rdp' as const) : ('vnc' as const) } } }];
    const opened = await (desktop
      ? (windows as DesktopWindows).openRestored(p.workspace, saved)
      : (windows as MainWindows).openRestored(p.workspace, saved));
    if (opened) tabs.closePane(p.id);
  }

  interface PanelTarget {
    ws: string;
    hostId: string;
    hostName: string;
    environment: Environment | null;
    endpoint: Endpoint;
    /** The card's own address, without Lumarack. */
    direct?: boolean;
  }
  let panel = $state<{ target: PanelTarget; phase: 'confirm' | 'blocked' | 'error'; url?: string; error?: string; pin?: boolean } | null>(null);

  /** Why a host did not open, or where it opened, shown above the tabs. */
  let notice = $state<{ text: string; action?: { label: string; run: () => void } } | null>(null);

  /** Opens a BMC panel; production asks first, and the confirming click opens it. */
  function requestPanel(h: { id: string; name: string }, environment: Environment | null, e: Endpoint, direct = false) {
    if (!current || !canConnect) return;
    const target = { ws: current.id, hostId: h.id, hostName: h.name, environment, endpoint: e, direct };
    if (environment === 'prod') panel = { target, phase: 'confirm' };
    else void launchPanel(target);
  }

  /** The panel opened last, so that a repeated click opens no second tab. */
  let lastPanel = { id: '', at: 0 };
  const panelRepeatMs = 2000;

  /** Opens the panel; tab is one the click already opened, if it did. */
  async function launchPanel(t: PanelTarget, tab?: Window | null) {
    panel = null;
    lastPanel = { id: t.endpoint.id, at: Date.now() };
    const res = await (t.direct ? openDirect(api, t.ws, t.hostId, t.endpoint.id, desktop) : openPanel(api, t.ws, t.hostId, t.endpoint.id, desktop, tab));
    if (res.ok === true) noteRecent(t.ws, t.hostId);
    // Another question came up meanwhile, or the user went on: this one only leaves a line.
    if (res.ok !== true && (destroyed || !active || dialogShown())) {
      lastPanel = { id: '', at: 0 };
      notice = { text: `The BMC panel of ${t.hostName} did not open. Try again.` };
      return;
    }
    if (res.ok === 'blocked') panel = { target: t, phase: 'blocked', url: res.url };
    else if (!res.ok) {
      lastPanel = { id: '', at: 0 };
      // 409: the certificate is not confirmed, or changed.
      panel = { target: t, phase: 'error', error: res.error, pin: res.status === 409 };
    } else if (desktop) notice = { text: `The BMC panel of ${t.hostName} opened in your web browser.` };
  }

  const addr = (e: Endpoint) => (e.address.includes(':') ? `[${e.address}]:${e.port}` : `${e.address}:${e.port}`);

  /** Records a host as recently opened in the open workspace. */
  function noteRecent(ws: string, hostId: string) {
    if (model?.workspace === ws) void model.noteRecent(hostId);
  }

  async function toggleFavorite(h: Host) {
    const m = model;
    if (!m) return;
    moveError = '';
    const err = await m.setFavorite(h.id, !m.isFavorite(h.id));
    if (model === m) moveError = err;
  }

  function openTerminal(h: { id: string; name: string }, environment: Environment | null, e: Endpoint, kind: PaneKind = 'terminal') {
    if (!current || !canConnect) return;
    // A host's server tools are open once (R0.15).
    const tools = kind === 'tools' ? paneOf(h.id, 'tools') : undefined;
    if (tools) return showPane(tools);
    // A new pane must show with its environment: the fleet view and another host's page give way.
    showTabs(current.id, h.id, kind, e.id);
    tabs.open({ workspace: current.id, hostId: h.id, hostName: h.name, environment, endpointId: e.id, endpoint: addr(e) }, kind);
    noteRecent(current.id, h.id);
  }

  /**
   * The server tools of a terminal pane's host (R0.15): beside the terminal
   * while its tab has room, else in a tab of their own.
   */
  function toolsBeside(p: Pane) {
    const ws = workspaces.find((w) => w.id === p.workspace);
    if (!ws || !canEdit(ws.role)) {
      tabs.notice = 'You cannot connect in this workspace.';
      return;
    }
    const open = tabs.panes.find((q) => q.kind === 'tools' && q.workspace === p.workspace && q.hostId === p.hostId);
    if (open) return showPane(open);
    const { workspace, hostId, hostName, environment, endpointId, endpoint } = p;
    const target = { workspace, hostId, hostName, environment, endpointId, endpoint };
    if (!tabs.split(p.id, 'right', target, 'tools')) tabs.open(target, 'tools');
  }

  /** The open terminal (or VNC screen) of a host of this workspace, if any. */
  const paneOf = (hostId: string, kind: PaneKind = 'terminal') =>
    tabs.panes.find((p) => p.kind === kind && p.workspace === current?.id && p.hostId === hostId);

  function showPane(p: Pane) {
    const tab = tabs.tabOf(p.id);
    if (!tab) return;
    // A tab with panes of other hosts is not on the host's page.
    if (hostPage && !owned(shownPages, tabs, tab)) showTabs();
    else showTabs(p.workspace, p.hostId, p.kind, p.endpointId);
    tabs.active = tab.id;
    tab.focused = p.id;
    tabs.focusAsks++;
  }

  interface Wish {
    kind: 'ssh' | 'sftp' | 'tools' | 'panel' | 'vnc' | 'rdp';
    endpointId?: string;
  }

  /** Connections being read from the server, so a repeated click opens one. */
  const connecting = new Set<string>();
  /** The connection last asked for; a slower, earlier one is dropped. */
  let wanted = '';

  /**
   * Opens a host: without a wish, its open terminal, else a terminal on its
   * first SSH endpoint, else its BMC panel, else VNC, else Remote Desktop. The endpoints and environment
   * are read now (the tree's row may be stale), so production asks before a
   * panel opens. A panel tab must open inside the click, so it is opened
   * blank at once when the row says a panel is what opens, and closed again
   * if it turns out not to be. Telnet never opens this way.
   */
  async function connect(h: Host, wish?: Wish) {
    const ws = current;
    if (!ws || !canConnect) return;
    notice = null;
    tabs.notice = '';
    const refs = h.endpoints ?? [];
    const onlyRemote = !refs.some((e) => e.kind === 'ssh' || isPanelKind(e.kind));
    const pane = wish ? undefined : (paneOf(h.id) ?? (onlyRemote ? (paneOf(h.id, 'vnc') ?? paneOf(h.id, 'rdp')) : undefined));
    if (pane) {
      wanted = '';
      return showPane(pane);
    }
    const likely = wish?.kind ?? firstKind(refs) ?? undefined;
    const key = `${h.id}:${likely ?? ''}:${wish?.endpointId ?? ''}`;
    wanted = key;
    if (connecting.has(key)) return;
    const shown = wish?.endpointId ?? refs.find((e) => isPanelKind(e.kind))?.id;
    if (likely === 'panel' && shown === lastPanel.id && Date.now() - lastPanel.at < panelRepeatMs) return;
    const tab = likely === 'panel' && !desktop && h.environment !== 'prod' ? blankTab() : undefined;
    const drop = () => tab?.close();
    connecting.add(key);
    let detail, settings;
    try {
      [detail, settings] = await Promise.all([getHost(api, ws.id, h.id), resolvedSettings(api, ws.id, { host: h.id })]);
    } catch {
      return drop(); // Not a valid ID: no request is sent.
    } finally {
      connecting.delete(key);
    }
    if (destroyed || !active || current?.id !== ws.id) return drop();
    // The user has moved on: another host was opened, or a dialog is up.
    // Opening now would take the keyboard, or swap a confirmation.
    if (wanted !== key || dialogOpen()) return drop();
    if (!detail.ok || !settings.ok) {
      drop();
      const failed = !detail.ok ? detail : !settings.ok ? settings : null;
      if (failed) notice = { text: errorText(failed) };
      return;
    }
    const host = detail.data.host;
    const environment = (settings.data.environment.value as Environment | null) ?? null;
    const all = detail.data.endpoints;
    const kind = wish?.kind ?? firstKind(all);
    const list = all.filter((e) =>
      kind === 'panel' ? isPanelKind(e.kind) : kind === 'vnc' || kind === 'rdp' ? e.kind === kind : e.kind === 'ssh',
    );
    const e = wish?.endpointId ? list.find((x) => x.id === wish.endpointId) : list[0];
    if (shownPages.some((p) => p.hostId === h.id)) fleet = null;
    else showTabs();
    if (!kind || !e) {
      drop();
      notice = {
        text: wish ? `That endpoint of ${host.name} is gone.` : `${host.name} has no SSH, BMC, VNC or RDP endpoint.`,
        action: editable ? { label: 'Add endpoint', run: () => void addEndpoint(h) } : undefined,
      };
      return;
    }
    if (kind === 'panel') {
      const target = { ws: ws.id, hostId: h.id, hostName: host.name, environment, endpoint: e };
      if (environment === 'prod') {
        drop();
        panel = { target, phase: 'confirm' };
      } else await launchPanel(target, tab);
      return;
    }
    drop();
    if (isRemoteKind(e.kind)) openRemote({ id: h.id, name: host.name }, environment, e);
    else openTerminal({ id: h.id, name: host.name }, environment, e, kind === 'sftp' || kind === 'tools' ? kind : 'terminal');
  }

  /** What opens a host by itself, of the endpoints it has. */
  function firstKind(list: { kind: Endpoint['kind'] }[]): Wish['kind'] | null {
    if (list.some((e) => e.kind === 'ssh')) return 'ssh';
    if (list.some((e) => isPanelKind(e.kind))) return 'panel';
    return list.some((e) => e.kind === 'vnc') ? 'vnc' : list.some((e) => e.kind === 'rdp') ? 'rdp' : null;
  }

  /** A request to the detail panel to open its Add endpoint dialog. */
  let addEndpointFor = $state<string | null>(null);

  async function addEndpoint(h: Host) {
    notice = null;
    hostPages.leave();
    showDetail();
    if (selected?.host?.id !== h.id) await goToHost(h);
    addEndpointFor = h.id;
  }

  /** The tree's row buttons and menus follow the endpoints the detail panel read. */
  function endpointsRead(hostId: string, endpoints: Endpoint[]) {
    untrack(() => {
      const lists = Object.values(model?.lists ?? {}).map((l) => l.hosts);
      for (const hosts of [...lists, model?.favorites ?? [], model?.recent ?? []]) {
        for (const h of hosts) if (h.id === hostId) h.endpoints = endpoints;
      }
    });
  }

  /** A form the row menu asked the detail panel to open, for the selected row only. */
  let formWanted = $state<{ key: string; form: HostForm } | null>(null);

  /** Selects the host and has its detail panel open the form, on screen. */
  function editHost(r: Row, form: HostForm) {
    showDetail();
    if (selected?.key !== r.key) choose(r);
    formWanted = { key: r.key, form };
  }

  /** The row menu that is open. */
  let menu = $state<{ row: Row; items: MenuItem[]; at: { x: number; y: number; right?: boolean } } | null>(null);

  const hasKind = (h: Host, is: (k: Endpoint['kind']) => boolean) => (h.endpoints ?? []).some((e) => is(e.kind));
  /** A host with both gets a BMC button on its row: a click opens the terminal. */
  const hasPanelButton = (r: Row) => canConnect && !!r.host && hasKind(r.host, (k) => k === 'ssh') && hasKind(r.host, isPanelKind);

  /** A row's actions, only those the role can take; the server decides each. */
  function rowMenu(r: Row): MenuItem[] {
    const out: MenuItem[] = [];
    const add = (id: string, label: string, run: () => void, more: Partial<MenuItem> = {}) => out.push({ id, label, run, ...more });
    const h = r.kind === 'host' ? r.host : undefined;
    if (h && canConnect) {
      const refs = h.endpoints ?? [];
      const ssh = refs.filter((e) => e.kind === 'ssh');
      const panels = refs.filter((e) => isPanelKind(e.kind));
      const vnc = refs.filter((e) => e.kind === 'vnc');
      const rdps = refs.filter((e) => e.kind === 'rdp');
      const which = (list: typeof refs, e: (typeof refs)[number]) => (list.length > 1 ? ` (${e.address}:${e.port})` : '');
      const pane = paneOf(h.id);
      if (pane) add('show', 'Show open terminal', () => showPane(pane), { icon: Eye });
      for (const e of ssh) add(`ssh:${e.id}`, `Open ${pane ? 'new ' : ''}terminal${which(ssh, e)}`, () => void connect(h, { kind: 'ssh', endpointId: e.id }), { icon: Terminal });
      for (const e of ssh) add(`sftp:${e.id}`, `Open files${which(ssh, e)}`, () => void connect(h, { kind: 'sftp', endpointId: e.id }), { icon: FolderOpen });
      add('page', 'Open host page', () => void openHostPage(h), { icon: LayoutDashboard });
      for (const e of ssh) add(`tools:${e.id}`, `Server tools${which(ssh, e)}…`, () => void connect(h, { kind: 'tools', endpointId: e.id }), { icon: Wrench });
      for (const e of panels) add(`panel:${e.id}`, `Open BMC panel${which(panels, e)}`, () => void connect(h, { kind: 'panel', endpointId: e.id }), { icon: Monitor });
      for (const e of vnc) add(`vnc:${e.id}`, `Open VNC${which(vnc, e)}`, () => void connect(h, { kind: 'vnc', endpointId: e.id }), { icon: ScreenShare });
      for (const e of rdps) add(`rdp:${e.id}`, `Open Remote Desktop${which(rdps, e)}`, () => void connect(h, { kind: 'rdp', endpointId: e.id }), { icon: AppWindow });
    }
    if (h) {
      add('favorite', model?.isFavorite(h.id) ? 'Remove from favourites' : 'Add to favourites', () => void toggleFavorite(h), {
        separator: out.length > 0,
        icon: model?.isFavorite(h.id) ? StarOff : Star,
      });
    }
    const own = r.kind === 'folder' && !r.folder?.ancestorOnly ? r.folder : undefined;
    if (editable && own) {
      add('new-host', 'New host here', () => begin({ mode: 'new-host', parent: own.id }), { separator: out.length > 0, icon: Server });
      add('new-folder', 'New folder here', () => begin({ mode: 'new-folder', parent: own.id }), { icon: FolderPlus });
    }
    const src = fleetSourceOf(r);
    if (src && !r.folder?.ancestorOnly) add('fleet', 'Hardware status', () => (fleet = src), { separator: out.length > 0, icon: Activity });
    if (canRunFleet && (h || own || r.kind === 'smart')) add('run', 'Run command…', () => runCommand(r), { separator: !src && out.length > 0, icon: SquareTerminal });
    if (editable && (h || own)) {
      add('rename', 'Rename…', () => renameRow(r), { separator: out.length > 0, icon: Pencil });
      if (h) add('endpoints', 'Edit endpoints…', () => editHost(r, 'endpoints'), { icon: Cable });
      if (h) add('ssh-settings', 'SSH settings…', () => editHost(r, 'ssh-settings'), { icon: KeyRound });
      // Installing a key names a stored login, so it takes the right that changing one does (T45).
      if (h && current && mayChangeLogin(current.id) && hasKind(h, (k) => k === 'ssh')) {
        add('install-key', 'Install SSH key…', () => editHost(r, 'install-key'), { icon: KeyRound });
      }
      if (h) add('duplicate', 'Duplicate', () => void duplicate(h), { icon: Copy });
      add('move', 'Move to…', () => startMove(r), { icon: FolderInput });
      if (h) add('choose', chosen.has(h.id) ? 'Unselect' : 'Select for editing', () => chosen.toggle(h.id), { icon: SquareCheck });
      add('delete', 'Delete…', () => deleteRow(r), { danger: true, icon: Trash });
    }
    return out;
  }

  function openMenu(row: Row, at: { x: number; y: number; right?: boolean }) {
    menu = { row, items: rowMenu(row), at };
  }

  /** What Add offers: a host or folder beside the selection, or an import. */
  function addItems(): MenuItem[] {
    return [
      { id: 'host', label: 'New host', icon: Server, run: () => begin({ mode: 'new-host', parent: parentOfSelection() }) },
      { id: 'folder', label: 'New folder', icon: FolderPlus, run: () => begin({ mode: 'new-folder', parent: parentOfSelection() }) },
      { id: 'import', label: 'Import hosts…', icon: Upload, separator: true, run: () => (transfer = 'import') },
      ...(current?.role === 'admin' ? [{ id: 'host-keys', label: 'Import host keys…', icon: KeyRound, run: () => (transfer = 'host-keys') }] : []),
    ];
  }

  function toolItems(): MenuItem[] {
    const out: MenuItem[] = [];
    if (canConnect && selected?.kind === 'host' && selected.host) {
      const h = selected.host;
      out.push({ id: 'page', label: `Host page of ${h.name}`, icon: LayoutDashboard, run: () => void openHostPage(h) });
    }
    if (canRunFleet) {
      out.push({ id: 'run', icon: SquareTerminal, label: selected && ['host', 'folder', 'smart'].includes(selected.kind) ? `Run command on ${selected.label}…` : 'Run command…', run: () => runCommand() });
      out.push({ id: 'runbooks', label: 'Runbooks', icon: BookOpen, run: openRunbooks });
    }
    if (desktop && canConnect) out.push({ id: 'serial', label: 'Serial console…', icon: Cable, run: () => (serialPicker = true) });
    out.push({ id: 'export', label: 'Export workspace…', icon: Download, separator: out.length > 0, run: () => (transfer = 'export') });
    return out;
  }

  /** The open workspace's Telnet policy (T9.7); null while unknown. */
  let telnetPolicy = $state<TelnetMode | null>(null);
  /** The selected host's Telnet targets, from its detail panel. */
  let telnet = $state<{ hostId: string; targets: TelnetTarget[] } | null>(null);
  const selectedTelnet = $derived(
    selected?.kind === 'host' && telnet && telnet.hostId === selected.host?.id && telnetPolicy === 'on' ? telnet.targets : [],
  );
  /** A Telnet pane waiting for the prod confirmation (T9.7 Decision 7). */
  let telnetConfirm = $state<{ target: TerminalTarget; run: () => void; cancel?: () => void } | null>(null);
  function cancelTelnet() {
    const c = telnetConfirm;
    telnetConfirm = null;
    c?.cancel?.();
  }

  /**
   * Opens or reconnects a Telnet pane through run; on a prod host the host
   * name is typed first, every time: a new pane, a split, Reconnect and
   * Connect alike.
   */
  function requestTelnet(target: TerminalTarget, run: () => void) {
    if (target.environment === 'prod') telnetConfirm = { target, run };
    else run();
  }

  function openTelnet(h: { id: string; name: string }, environment: Environment | null, t: TelnetTarget) {
    if (!current || !canConnect) return;
    const ws = current.id;
    const target = { workspace: ws, hostId: h.id, hostName: h.name, environment, endpointId: t.id, endpoint: telnetAddr(t) };
    requestTelnet(target, () => {
      showTabs(ws, h.id, 'telnet');
      tabs.open(target, 'telnet');
      noteRecent(ws, h.id);
    });
  }

  /** The serial console picker (T10.5b2, desktop only) is open. */
  let serialPicker = $state(false);
  /** A serial pane waiting for the prod confirmation on Reconnect. */
  let serialConfirm = $state<{ pane: Pane; port: string; run: () => void } | null>(null);

  /** The workspace's hosts a serial port can be tied to: each root folder's subtree and the unfiled ones. */
  async function loadSerialHosts(): Promise<{ hosts: PickHost[]; complete: boolean }> {
    const ws = current;
    if (!ws || !model) return { hosts: [], complete: false };
    try {
      const pages = await Promise.all([
        listHosts(api, ws.id, { unfiled: true }, null),
        ...model.childFolders(null).map((f) => subtreeHosts(api, ws.id, f.id)),
      ]);
      const out = new Map<string, PickHost>();
      let complete = true;
      for (const page of pages) {
        if (!page.ok) complete = false;
        else {
          // More than one page (or the subtree limit) is not the whole list.
          if (page.data.next !== null || page.data.hosts.length >= fleetLimit) complete = false;
          for (const h of page.data.hosts) out.set(h.id, { id: h.id, name: h.name, environment: h.environment });
        }
      }
      return { hosts: [...out.values()].sort((a, b) => byHostName(a.name, b.name)), complete };
    } catch {
      return { hosts: [], complete: false };
    }
  }

  /** The hosts a new pane can open on (R0.10): the workspace's hosts with an SSH endpoint. */
  const paneHosts: PaneHosts = {
    async load() {
      const ws = current;
      if (!ws || !model) return { hosts: [], complete: false };
      try {
        const pages = await Promise.all([
          listHosts(api, ws.id, { unfiled: true }, null),
          ...model.childFolders(null).map((f) => subtreeHosts(api, ws.id, f.id)),
        ]);
        const out = new Map<string, HostOption>();
        let complete = true;
        for (const page of pages) {
          if (!page.ok) complete = false;
          else {
            if (page.data.next !== null || page.data.hosts.length >= fleetLimit) complete = false;
            for (const h of page.data.hosts) {
              if (h.endpoints && !h.endpoints.some((e) => e.kind === 'ssh')) continue;
              out.set(h.id, { id: h.id, name: h.name, environment: h.environment });
            }
          }
        }
        return { hosts: [...out.values()].sort((a, b) => byHostName(a.name, b.name)), complete };
      } catch {
        return { hosts: [], complete: false };
      }
    },
    async target(hostId) {
      const ws = current;
      if (!ws || !canConnect) return 'You cannot connect in this workspace.';
      let detail, hostSettings;
      try {
        [detail, hostSettings] = await Promise.all([getHost(api, ws.id, hostId), resolvedSettings(api, ws.id, { host: hostId })]);
      } catch {
        return 'That host cannot be opened.';
      }
      if (!detail.ok) return errorText(detail);
      if (!hostSettings.ok) return errorText(hostSettings);
      const e = detail.data.endpoints.find((x) => x.kind === 'ssh');
      const name = detail.data.host.name;
      if (!e) return `${name} has no SSH endpoint.`;
      const environment = (hostSettings.data.environment.value as Environment | null) ?? null;
      noteRecent(ws.id, hostId);
      return { workspace: ws.id, hostId, hostName: name, environment, endpointId: e.id, endpoint: addr(e) };
    },
  };

  /**
   * Opens the port the picker chose. The tied host's environment is read
   * again: prod without the typed name never opens, and confirm=prod goes
   * only with a host that is prod now.
   */
  async function openSerial(c: SerialChoice, saveError: string) {
    serialPicker = false;
    if (!current || !canConnect) return;
    const ws = current.id;
    tabs.notice = saveError;
    let environment: Environment | null = null;
    if (c.host) {
      let res;
      try {
        res = await resolvedSettings(api, ws, { host: c.host.id });
      } catch {
        return;
      }
      if (!res.ok) {
        tabs.notice = errorText(res);
        return;
      }
      environment = (res.data.environment.value as Environment | null) ?? null;
      if (environment === 'prod' && !c.confirmProd) {
        tabs.notice = `${c.host.name} is a prod host now. Open the serial console again and type its name.`;
        return;
      }
    }
    showTabs(ws, c.host?.id, 'serial');
    tabs.open(
      { workspace: ws, hostId: c.host?.id ?? '', hostName: c.host?.name ?? 'Serial', environment, endpointId: c.port.id, endpoint: c.port.label },
      'serial',
      {
        serial: {
          portId: c.port.id,
          label: c.port.label,
          settings: c.settings,
          hostTied: !!c.host,
          confirmProd: environment === 'prod' && c.confirmProd,
          target: c.port.detail,
        },
      },
    );
  }

  /**
   * Reconnect on a serial pane (T10.5b2): port IDs change at every listing,
   * so the ports are listed again and the port found by its label (gone: a
   * notice). A tied host's link is compared with what was saved (or what
   * the pane opened with), the host's environment is read again, and prod
   * asks for the host name again.
   */
  async function reconnectSerial(p: Pane) {
    const sp = p.serial;
    tabs.notice = '';
    if (!sp) return;
    const listed = await listPorts(api, p.workspace);
    if (!listed.ok) {
      tabs.notice = listed.message;
      return;
    }
    const port = listed.ports.find((x) => x.label === sp.label);
    if (!port) {
      tabs.notice = `The serial port ${sp.label} is gone. Check the cable and open it again.`;
      return;
    }
    const settings = tabs.sessions.get(p.id)?.settings ?? sp.settings;
    let environment: Environment | null = null;
    if (sp.hostTied) {
      const prefs = await getSerialPrefs(api, p.workspace);
      const entry = prefs.ok ? prefs.data.get(sp.label) : undefined;
      const known = entry && entry.host === p.hostId ? entry : { settings: sp.settings, host: p.hostId, target: sp.target };
      if (tieState(known, port) === 'changed') {
        tabs.notice = `The cable link of ${sp.label} now points somewhere else. Open it again from Serial console and check the host.`;
        return;
      }
      let res;
      try {
        res = await resolvedSettings(api, p.workspace, { host: p.hostId });
      } catch {
        return;
      }
      if (!res.ok) {
        tabs.notice = errorText(res);
        return;
      }
      environment = (res.data.environment.value as Environment | null) ?? null;
      for (const q of tabs.panes) if (q.workspace === p.workspace && q.hostId === p.hostId) q.environment = environment;
    }
    if (!tabs.pane(p.id)) return;
    const next = { ...sp, portId: port.id, settings, target: port.detail, confirmProd: environment === 'prod' };
    const run = () => {
      if (tabs.pane(p.id)) tabs.reconnectSerial(p.id, next, environment);
    };
    if (environment === 'prod') serialConfirm = { pane: { ...p, environment }, port: sp.label, run };
    else run();
  }

  /**
   * The shells of this computer (R0.11): read in the desktop app only, when
   * a workspace opens or the page comes back (the setting is another page).
   */
  let localShells = $state<{ workspace: string; list: LocalShells } | null>(null);
  async function loadShells(ws: Workspace) {
    if (!desktop || !canEdit(ws.role)) return;
    const res = await listShells(api, ws.id);
    if (current?.id === ws.id) localShells = res.ok ? { workspace: ws.id, list: res.data } : null;
  }
  const shellsHere = $derived(
    canConnect && localShells && localShells.workspace === current?.id && localShells.list.enabled && localShells.list.shells.length > 0
      ? localShells.list
      : null,
  );

  /** A shell of this computer in a new tab, in the empty pane fill, or beside pane at. */
  function openLocal(shell: LocalShell, where: { fill?: number; beside?: number; edge?: Edge } = {}) {
    if (!current || !shellsHere) return;
    const { target, local } = localPane(current.id, shell, shellsHere.elevated);
    noteShell(shell.id);
    showTabs();
    tabs.notice = '';
    if (where.fill !== undefined) tabs.fill(where.fill, target, 'local', { local });
    else if (where.beside !== undefined) {
      if (!tabs.split(where.beside, where.edge ?? 'right', target, 'local', { local })) tabs.notice = 'A tab holds at most 8 panes.';
    } else tabs.open(target, 'local', { local });
  }

  /** The empty pane's shells. */
  function localItems(fill: number): MenuItem[] {
    return (shellsHere?.shells ?? []).map((s) => ({ id: s.id, label: s.label, run: () => openLocal(s, { fill }) }));
  }

  /** What a new tab on a host opens: what a click on it would open by itself. */
  const newTabKind = (h: Host): Wish['kind'] => firstKind(h.endpoints ?? []) ?? 'ssh';

  /** A new session to a host, through the same open as a click on it. */
  function newTab(h: Host) {
    // First, while the click still allows a new browser tab.
    void connect(h, { kind: newTabKind(h) });
    void goToHost(h, false);
  }

  /** The most hosts each of the new tab menu's groups lists. */
  const newTabHosts = 8;

  /**
   * The plus button after the tabs (R0.12): this computer's shells, the last
   * used first, then open, favourite and recent hosts, then any other host.
   */
  function newTabItems(): MenuItem[] {
    if (pageTabs) {
      const files = hostPage?.section === 'files';
      const icon = files ? FolderOpen : Terminal;
      const kind = files ? 'sftp' : 'ssh';
      const items: MenuItem[] = shownPages
        .filter((p) => p.endpointId)
        .map((p) => ({ id: `new:${p.id}`, label: `${files ? 'New files tab' : 'New terminal'} on ${p.hostName}`, environment: p.environment, icon, run: () => openOnPage(p, kind) }));
      if (items.length > 1) items.push({ id: 'both', label: 'Both in one tab', icon, separator: true, run: () => openOnPages(kind) });
      return items;
    }
    const out: MenuItem[] = [];
    const ws = current;
    if (!ws) return out;
    if (shellsHere) {
      for (const s of shellsLastFirst(shellsHere.shells, lastShell())) {
        out.push({ id: `local:${s.id}`, label: s.label, icon: SquareTerminal, run: () => openLocal(s) });
      }
    } else if (desktop && canConnect && localShells?.workspace === ws.id && !localShells.list.enabled) {
      out.push({ id: 'local-on', label: 'Turn on local terminals…', icon: SquareTerminal, run: () => void turnOnLocal() });
    }
    if (!canConnect || !model) return out;
    const known = new Map<string, Host>();
    for (const list of [...Object.values(model.lists).map((l) => l.hosts), model.recent, model.favorites]) {
      for (const h of list) known.set(h.id, h);
    }
    const listed = new Set<string>();
    const group = (hosts: Host[], icon: MenuItem['icon'], what: string) => {
      let first = true;
      for (const h of hosts.filter((h) => !listed.has(h.id)).slice(0, newTabHosts)) {
        listed.add(h.id);
        const environment = (h.environment as Environment | null) ?? null;
        out.push({ id: `${what}:${h.id}`, label: h.name, environment, icon, separator: first && out.length > 0, run: () => newTab(h) });
        first = false;
      }
    };
    const open = new Map<string, Host>();
    for (const p of tabs.panes) {
      if (p.workspace !== ws.id || !p.hostId || (p.kind !== 'terminal' && p.kind !== 'sftp' && p.kind !== 'tools' && p.kind !== 'vnc' && p.kind !== 'rdp')) continue;
      const h = known.get(p.hostId) ?? ({ id: p.hostId, name: p.hostName, folderId: null } as Host);
      // The pane read the environment when it opened: newer than the tree's row.
      open.set(h.id, { ...h, environment: p.environment } as Host);
    }
    group([...open.values()], Terminal, 'open');
    group(model.favorites, Star, 'favorite');
    group(model.recent, History, 'recent');
    out.push({
      id: 'other',
      label: 'Other host…',
      icon: Search,
      separator: out.length > 0,
      run: () => {
        paletteOpens = true;
        paletteOpen = true;
      },
    });
    return out;
  }

  /** Turns local terminals on: the operating system's own dialog answers, never this page. */
  async function turnOnLocal() {
    const ws = current;
    if (!ws || !desktop) return;
    const waiting = 'Waiting for your answer in the dialog…';
    tabs.notice = waiting;
    const res = await api.setLocalTerminal(true);
    if (!res.ok) {
      tabs.notice = res.message;
      return;
    }
    if (tabs.notice === waiting) tabs.notice = '';
    if (current?.id === ws.id) await loadShells(ws);
  }

  /** What a copy of a pane opens, after the checks of a normal open; a string says why not. */
  async function copyOf(p: Pane): Promise<RestoreTarget | string> {
    const { workspace, hostId, hostName, environment, endpointId, endpoint, kind } = p;
    const target = { workspace, hostId, hostName, environment, endpointId, endpoint };
    if (kind === 'empty') return { ...target, kind };
    const ws = workspaces.find((w) => w.id === workspace);
    if (!ws || !canEdit(ws.role)) return 'You cannot connect in this workspace.';
    if (kind === 'local') {
      const sh = p.local;
      if (!desktop || !sh) return disabledText;
      const res = await listShells(api, workspace);
      if (!res.ok) return errorText(res);
      if (!res.data.enabled) return disabledText;
      const shell = res.data.shells.find((s) => s.id === sh.shellId);
      return shell ? { ...localPane(workspace, shell, res.data.elevated).target, kind, local: { ...sh, elevated: res.data.elevated } } : goneText(sh.shellId);
    }
    let detail, hostSettings;
    try {
      [detail, hostSettings] = await Promise.all([getHost(api, workspace, hostId), resolvedSettings(api, workspace, { host: hostId })]);
    } catch {
      return 'That host cannot be opened.';
    }
    if (!detail.ok) return errorText(detail);
    if (!hostSettings.ok) return errorText(hostSettings);
    const now = (hostSettings.data.environment.value as Environment | null) ?? null;
    const name = detail.data.host.name;
    for (const q of tabs.panes) if (q.workspace === workspace && q.hostId === hostId) q.environment = now;
    // A Telnet pane names a Telnet target, which the server checks when it connects.
    if (kind === 'telnet') return { ...target, hostName: name, environment: now, kind };
    const e = detail.data.endpoints.find((x) => x.id === endpointId && x.kind === (kind === 'vnc' || kind === 'rdp' ? kind : 'ssh'));
    if (!e) return `That endpoint of ${name} is gone.`;
    return { ...target, hostName: name, environment: now, endpoint: addr(e), kind };
  }

  /** The Telnet prod confirmation as an answer: true once the user confirmed. */
  const confirmedTelnet = (target: TerminalTarget) =>
    new Promise<boolean>((done) => {
      if (target.environment !== 'prod') done(true);
      else telnetConfirm = { target, run: () => done(true), cancel: () => done(false) };
    });

  let copying = false;

  /**
   * Duplicate tab (R0.12): new sessions to the same targets in the same
   * layout. Nothing of the running sessions is carried over; serial panes are
   * left out, since a port opens only once.
   */
  async function duplicateTab(id: number) {
    const tab = tabs.tab(id);
    if (!tab || copying) return;
    copying = true;
    try {
      tabs.notice = '';
      const layout = $state.snapshot(tab.layout);
      const focused = tab.focused;
      const panes = tabs.panesOf(tab);
      const items = new Map<number, RestoreTarget | null>();
      for (const p of panes) {
        const copy = p.kind === 'serial' ? null : await copyOf(p);
        if (typeof copy === 'string') {
          tabs.notice = copy;
          return;
        }
        items.set(p.id, copy);
      }
      for (const c of items.values()) {
        if (c?.kind !== 'telnet') continue;
        if (!(await confirmedTelnet(c))) return;
        // The next confirmation is a new dialog, with nothing typed.
        await tick();
      }
      if (destroyed || !active || dialogOpen()) return;
      if (panes.every((p) => p.kind === 'serial' || p.kind === 'empty')) {
        tabs.notice = 'Serial ports can only be open once, so there is nothing to duplicate.';
        return;
      }
      fleet = null;
      tabs.openCopy(layout, focused, items);
      for (const c of items.values()) {
        if (c?.local) noteShell(c.local.shellId);
        else if (c && c.hostId) noteRecent(c.workspace, c.hostId);
      }
      if (panes.some((p) => p.kind === 'serial')) tabs.notice = 'Serial ports can only be open once, so the serial pane was left out.';
    } finally {
      copying = false;
    }
  }

  /**
   * Open again on a local pane, always the user's click: the shells are read
   * again, and one that is gone, or turned off, says so.
   */
  async function reconnectLocal(p: Pane) {
    tabs.notice = '';
    const sh = p.local;
    if (!desktop || !sh) return;
    const res = await listShells(api, p.workspace);
    if (!res.ok) {
      tabs.notice = errorText(res);
      return;
    }
    if (!res.data.enabled) {
      tabs.notice = disabledText;
      return;
    }
    if (!res.data.shells.some((s) => s.id === sh.shellId)) {
      tabs.notice = goneText(sh.shellId);
      return;
    }
    const pane = tabs.pane(p.id);
    if (!pane?.local) return;
    pane.local.elevated = res.data.elevated;
    tabs.reconnect(p.id);
  }

  /** The selected host's only SSH endpoint opens at once; with several, the palette lists them. */
  function terminalFromSelection() {
    const h = selected?.kind === 'host' ? selected.host : null;
    if (!h || !canConnect) return;
    if (selectedSsh.length === 1) openTerminal(h, ssh!.environment, selectedSsh[0]);
    else if (selectedSsh.length > 1) paletteOpen = true;
  }

  /** A host dragged from the tree, which a pane edge takes as a new terminal. */
  let dragHost = $state<{ id: string; name: string } | null>(null);

  /**
   * A host dropped on a pane edge opens there with the environment the
   * server resolves now (never the tree row's) if it has exactly one SSH
   * endpoint; otherwise the panes say why.
   */
  async function dropHost(h: { id: string; name: string }, at: number, edge: Edge) {
    const ws = current;
    if (!ws || !canConnect) return;
    tabs.notice = '';
    let detail, settings;
    try {
      [detail, settings] = await Promise.all([getHost(api, ws.id, h.id), resolvedSettings(api, ws.id, { host: h.id })]);
    } catch {
      return; // Not a valid ID: no request is sent.
    }
    // The pane may have closed, or the workspace changed, meanwhile.
    if (!tabs.pane(at) || current?.id !== ws.id) return;
    const empty = tabs.pane(at)?.kind === 'empty';
    const failed = !detail.ok ? detail : !settings.ok ? settings : null;
    if (failed || !detail.ok || !settings.ok) {
      if (failed) tabs.notice = errorText(failed);
      return;
    }
    const name = detail.data.host.name;
    const eps = detail.data.endpoints.filter((e) => e.kind === 'ssh');
    if (eps.length !== 1) {
      tabs.notice = eps.length
        ? `${name} has several SSH endpoints. Select it and use Open terminal to pick one.`
        : `${name} has no SSH endpoint.`;
      return;
    }
    const environment = (settings.data.environment.value as Environment | null) ?? null;
    const e = eps[0];
    const target = { workspace: ws.id, hostId: h.id, hostName: name, environment, endpointId: e.id, endpoint: addr(e) };
    if (empty ? tabs.fill(at, target) : tabs.split(at, edge, target)) noteRecent(ws.id, h.id);
    else tabs.notice = 'A tab holds at most 8 panes.';
  }

  /**
   * Splits a pane onto its own host with the environment the server
   * resolves now, which every open pane on that host then shows too: the
   * pane's own may be stale (the host may have become prod since).
   */
  async function splitPane(p: Pane, edge: Edge) {
    if (!tabs.canSplit(tabs.tabOf(p.id))) return;
    tabs.notice = '';
    // A serial pane is not split: its port is opened from the picker (T10.5b2).
    // An empty pane has no host to split onto (R0.10).
    if (p.kind === 'serial' || p.kind === 'empty') return;
    // A split of a VNC or RDP pane opens the same screen again (R0.11); the new pane
    // reads the environment and asks on prod itself.
    if (p.kind === 'vnc' || p.kind === 'rdp') {
      tabs.split(p.id, edge, p, p.kind);
      return;
    }
    // A split of a local pane opens the same shell of this computer again (R0.11).
    if (p.kind === 'local') {
      const shell = shellsHere?.shells.find((s) => s.id === p.local?.shellId);
      if (shell && p.workspace === current?.id) openLocal(shell, { beside: p.id, edge });
      else tabs.notice = shell ? 'Switch to this pane’s workspace to split it.' : goneText(p.local?.shellId ?? '');
      return;
    }
    let res;
    try {
      res = await resolvedSettings(api, p.workspace, { host: p.hostId });
    } catch {
      return;
    }
    if (!res.ok) {
      tabs.notice = errorText(res);
      return;
    }
    const environment = (res.data.environment.value as Environment | null) ?? null;
    for (const q of tabs.panes) if (q.workspace === p.workspace && q.hostId === p.hostId) q.environment = environment;
    if (!tabs.pane(p.id)) return;
    // A split of a Telnet pane opens another Telnet pane on the same target (T9.7).
    if (p.kind === 'telnet') {
      const target = { ...p, environment };
      requestTelnet(target, () => {
        if (tabs.pane(p.id) && !tabs.split(p.id, edge, target, 'telnet')) tabs.notice = 'A tab holds at most 8 panes.';
      });
    } else tabs.split(p.id, edge, { ...p, environment });
  }

  /**
   * Reconnect or Connect on a Telnet pane (T9.7): the environment is read
   * again (the host may have become prod since the pane opened), every
   * pane on that host shows it, and prod asks first.
   */
  async function reconnectTelnet(p: Pane) {
    tabs.notice = '';
    let res;
    try {
      res = await resolvedSettings(api, p.workspace, { host: p.hostId });
    } catch {
      return;
    }
    if (!res.ok) {
      tabs.notice = errorText(res);
      return;
    }
    const environment = (res.data.environment.value as Environment | null) ?? null;
    for (const q of tabs.panes) if (q.workspace === p.workspace && q.hostId === p.hostId) q.environment = environment;
    if (!tabs.pane(p.id)) return;
    requestTelnet({ ...p, environment }, () => {
      if (tabs.pane(p.id)) tabs.reconnect(p.id);
    });
  }

  /** The login a pane was refused for, being entered again. */
  let relogin = $state<Parameters<ChangeLogin['open']>[0] | null>(null);
  const mayChangeLogin = (id: string) => workspaces.some((w) => w.id === id && w.role === 'admin' && !w.limited);
  setChangeLogin({ can: mayChangeLogin, open: (at) => (relogin = at) });
  /** Counts logins changed from a pane, so that the host's detail is read again. */
  let loginsChanged = $state(0);

  /** A terminal refused for its host key: select the host and focus that key. */
  async function showHostKey(t: Pick<Pane, 'workspace' | 'hostId' | 'endpointId'>) {
    const ws = workspaces.find((w) => w.id === t.workspace);
    if (!ws) return;
    hostPages.leave();
    focusEndpoint = null;
    const url = new URL(location.href);
    url.searchParams.set('w', ws.id);
    url.searchParams.set('host', t.hostId);
    url.searchParams.delete('folder');
    try {
      pushState(url, {});
    } catch {
      // Before the router starts.
    }
    if (current?.id === ws.id && model) await restore(model);
    else await open(ws, true);
    showDetail();
    // The refused connection may just have brought the key: the panel reads it again.
    visit++;
    focusEndpoint = t.endpointId;
  }

  /** A panel refused for its certificate: select the host and focus it. */
  async function showPin(t: PanelTarget) {
    panel = null;
    if (!model) return;
    hostPages.leave();
    showDetail();
    await goToHost({ id: t.hostId, name: t.hostName, folderId: hostFolder(t.hostId), environment: t.environment }, false);
    focusEndpoint = null;
    await tick();
    focusEndpoint = t.endpoint.id;
  }

  /** The folder of a host the tree has loaded, else none. */
  function hostFolder(id: string): string | null {
    for (const list of Object.values(model?.lists ?? {})) {
      const h = list.hosts.find((x) => x.id === id);
      if (h) return h.folderId;
    }
    return null;
  }

  /**
   * Tab shortcuts, which browsers let a page use: Alt+Shift+T opens a
   * terminal on the selected host, Alt+Shift+W closes the focused pane (the
   * tab with its last pane), Alt+Shift+Right and Left switch tabs, and
   * Alt+Shift+Up leaves the terminal for its tab (Tab goes to the shell
   * there). Alt+Shift+= splits the focused pane right and Alt+Shift+- down;
   * Alt+Shift+] and [ move the focus to the next and previous pane, and
   * Alt+Shift+F makes the focused pane fill the window (and back), and
   * Alt+Shift+D duplicates the tab. Escape is
   * never taken: it reaches the terminal.
   */
  const shortcutKeys = ['KeyT', 'KeyW', 'ArrowRight', 'ArrowLeft', 'ArrowUp', 'Equal', 'Minus', 'BracketRight', 'BracketLeft', 'KeyF', 'KeyD'];
  const isTabShortcut = (e: KeyboardEvent) =>
    e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && shortcutKeys.includes(e.code);
  /** A macro shortcut the user bound (T9.5); any other Ctrl+Alt key goes to the terminal. */
  const macroOfKey = (e: KeyboardEvent): Macro | undefined => {
    const key = shortcutOf(e);
    return key && macros?.phase === 'ready' ? macros.byShortcut(key) : undefined;
  };
  const isShortcut = (e: KeyboardEvent) => isTabShortcut(e) || !!macroOfKey(e);
  onDestroy(() => tabs.recorder.cancel());

  /**
   * The pane that keys, macros and splits act on. On a host page only one that
   * the page shows: the last used terminal may be another host's, unseen.
   */
  const focusedPane = $derived(
    hostPage && !sectionTabs.some((t) => t.id === tabs.active) ? undefined : tabs.pane(tabs.tab(tabs.active)?.focused ?? -1),
  );

  function tabKey(event: KeyboardEvent) {
    event.preventDefault();
    if (event.code === 'KeyT') {
      if (hostPage) openOnPages('ssh');
      else terminalFromSelection();
    }
    // The panes are hidden under the fleet view and most of a host page: nothing acts on them unseen.
    else if (fleet || (hostPage && !focusedPane)) return;
    else if (event.code === 'KeyD' && tabs.active !== null) void duplicateTab(tabs.active);
    else if (event.code === 'KeyW' && event.repeat) return;
    else if (event.code === 'KeyW' && focusedPane) tabs.closePane(focusedPane.id);
    else if ((event.code === 'Equal' || event.code === 'Minus') && focusedPane)
      void splitPane(focusedPane, event.code === 'Equal' ? 'right' : 'bottom');
    else if (event.code === 'KeyF' && focusedPane) {
      tabs.maximized = tabs.maximized === null ? focusedPane.id : null;
      tabs.focusAsks++;
    } else if (event.code === 'BracketRight') tabs.focusNext(1);
    else if (event.code === 'BracketLeft') tabs.focusNext(-1);
    else if (event.code === 'ArrowRight') tabs.move(1, pageTabs ? sectionTabs : undefined);
    else if (event.code === 'ArrowLeft') tabs.move(-1, pageTabs ? sectionTabs : undefined);
    else if (event.code === 'ArrowUp' && tabs.active !== null)
      document.querySelector<HTMLElement>(`[data-tab="${tabs.active}"]`)?.focus();
  }

  /** Selects a row, as the user did, and records it in the history. */
  function choose(row: Row | null) {
    focusEndpoint = null;
    formWanted = null;
    selectGen++;
    selected = row;
    if (current) writeURL(current.id, row, true);
  }

  /** Expands a folder and every folder above it, bounded against cycles. */
  function reveal(m: TreeModel, id: string | null) {
    const seen = new Set<string>();
    for (let cur = id; cur && !seen.has(cur); cur = m.folder(cur)?.parentId ?? null) {
      seen.add(cur);
      m.setExpanded(folderKey(cur), true);
    }
  }

  /** Selects the host or folder named in the URL, opening the tree down to it. */
  async function restore(m: TreeModel) {
    const gen = ++selectGen;
    const q = new URL(location.href).searchParams;
    const hostId = q.get('host');
    const folderId = q.get('folder');
    if (hostId) {
      let res: Awaited<ReturnType<typeof getHost>> | null = null;
      try {
        res = await getHost(api, m.workspace, hostId);
      } catch {
        // Not a valid ID ('.', '..'): no request is sent.
      }
      if (model !== m || gen !== selectGen) return;
      if (!res?.ok) {
        selected = null;
        writeURL(m.workspace, null);
        return;
      }
      const folder = res.data.host.folderId;
      reveal(m, folder);
      const group = folder ? folderKey(folder) : unfiledKey;
      m.setExpanded(group, true);
      await m.loadHosts(group);
      if (gen === selectGen) selectKey(m, hostKey(group, hostId));
    } else if (folderId && m.folder(folderId)) {
      reveal(m, m.folder(folderId)!.parentId);
      selectKey(m, folderKey(folderId));
    } else {
      selected = null;
    }
  }

  // Settings cleared the recent hosts: the tree held here forgets them too.
  onMount(() => {
    const onCleared = (e: Event) => {
      const m = model;
      if (m && (e as CustomEvent<string[]>).detail.includes(m.workspace)) m.forgetRecent();
    };
    window.addEventListener('lumarack:recent-cleared', onCleared);
    return () => window.removeEventListener('lumarack:recent-cleared', onCleared);
  });

  // Back and forward: a new workspace opens; otherwise the selection follows the URL.
  onMount(() => {
    const onPop = () => {
      // Coming back from another page is resume's work.
      if (!active || location.pathname !== '/') return;
      // Back leaves a host page for the workspace.
      choosingHost = null;
      if (hostPages.page) hostPages.leave();
      const w = new URL(location.href).searchParams.get('w');
      const ws = workspaces.find((x) => x.id === w);
      if (ws && ws.id !== current?.id) void open(ws, true);
      else if (model) void restore(model);
    };
    window.addEventListener('popstate', onPop);
    return () => {
      window.removeEventListener('popstate', onPop);
      destroyed = true;
      redfish?.stop();
    };
  });

  async function start() {
    phase = 'loading';
    const res = await listWorkspaces(api);
    if (!res.ok) {
      loadError = errorText(res);
      phase = 'failed';
      return;
    }
    workspaces = res.data;
    phase = 'ready';
    const wanted = new URL(location.href).searchParams.get('w');
    const ws = workspaces.find((w) => w.id === wanted) ?? workspaces[0];
    if (ws) await open(ws, ws.id === wanted);
  }

  /** Opens a workspace; with keep, the selection in the URL is restored. */
  async function open(ws: Workspace, keep = false) {
    if (current && current.id !== ws.id) {
      tabs.recorder.cancel();
      // A host page of the other workspace would act with this one's rights.
      if (hostPages.page && hostPages.page.workspace !== ws.id) hostPages.leave();
    }
    current = ws;
    selectGen++;
    choosingHost = null;
    selected = null;
    treeError = '';
    edit = null;
    moving = null;
    transfer = null;
    moveError = '';
    paletteOpen = false;
    menu = null;
    notice = null;
    addEndpointFor = null;
    formWanted = null;
    void loadShells(ws);
    fleet = null;
    chosen.clear();
    bulk = null;
    telnetPolicy = null;
    telnet = null;
    void getTelnetPolicy(api, ws.id).then((res) => {
      if (current?.id === ws.id) telnetPolicy = res.ok ? res.data : null;
    });
    saved.skipPending(false);
    saved.notice = '';
    if (!keep) writeURL(ws.id, null);
    model = null;
    redfish?.stop();
    redfish = null;
    if (destroyed) return;
    redfish = new RedfishStatus(api, ws.id);
    redfish.start();
    macroPanel = false;
    sendingMacro = null;
    asking = null;
    void readAssistant(ws.id);
    macros = new MacroStore(api, ws.id);
    void macros.load();
    const m = new TreeModel(api, ws.id, () => ({ favourites: settings.showFavourites, recent: settings.showRecent }));
    opening = m;
    const err = await m.load();
    if (opening !== m) return;
    treeError = err;
    if (err) return;
    model = m;
    if (keep) await restore(m);
    if (model === m) writeURL(ws.id, selected);
    // The layout marked "open at start", disconnected, once per workspace (T9.2d).
    if (model === m) void saved.openAtStart(ws.id);
  }

  let detail = $state<Detail>();
  /** Leaving for another page: dialogs and menus of this one close, polling stops. */
  function suspend() {
    // Another page of Lumarack: the host page is left, and stays open for the way back.
    hostPages.forgetSudo();
    askingSudo = null;
    choosingHost = null;
    paletteOpen = false;
    menu = null;
    edit = null;
    moving = null;
    macroPanel = false;
    macroPrefill = '';
    sendingMacro = null;
    asking = null;
    panel = null;
    cancelTelnet();
    serialConfirm = null;
    serialPicker = false;
    paletteOpens = false;
    rdp = null;
    transfer = null;
    bulk = null;
    relogin = null;
    detail?.closeDialogs();
    formWanted = null;
    wanted = '';
    redfish?.stop();
  }

  /** Bumped on every return, so that the detail panel reads again. */
  let visit = $state(0);

  /**
   * Back on this page: what other pages may have changed (workspaces, rights,
   * hosts, profiles, macros) is read again, and the address is honoured.
   * Open terminals are not touched.
   */
  async function resume() {
    if (phase !== 'ready') {
      void start();
      return;
    }
    const res = await listWorkspaces(api);
    if (destroyed || !active) return;
    if (res.ok) workspaces = res.data;
    for (const p of shownPages) {
      p.tools.back();
      void p.tools.prod();
    }
    const q = new URL(location.href).searchParams;
    const ws = workspaces.find((w) => w.id === q.get('w')) ?? workspaces.find((w) => w.id === current?.id) ?? workspaces[0];
    if (!ws) {
      // The last one was deleted, or the user left it.
      current = null;
      model = null;
      selected = null;
      return;
    }
    if (ws.id !== current?.id || !model) {
      await open(ws, ws.id === q.get('w'));
      return;
    }
    current = ws;
    const m = model;
    redfish?.stop();
    redfish = new RedfishStatus(api, ws.id);
    redfish.start();
    void macros?.load();
    void readAssistant(ws.id);
    void loadShells(ws);
    void getTelnetPolicy(api, ws.id).then((r) => {
      if (current?.id === ws.id) telnetPolicy = r.ok ? r.data : null;
    });
    await refresh(m);
    if (destroyed || !active || model !== m) return;
    if (q.has('host') || q.has('folder')) await restore(m);
    else writeURL(ws.id, selected);
    visit++;
  }

  let wasActive = true;
  $effect(() => {
    const now = active;
    untrack(() => {
      if (now === wasActive) return;
      wasActive = now;
      if (now) void resume();
      else suspend();
    });
  });

  function pick(event: Event) {
    const ws = workspaces.find((w) => w.id === (event.currentTarget as HTMLSelectElement).value);
    if (ws) void open(ws);
  }

  /** The picker's marker for a workspace: a folder-scoped member sees "Limited access", not a role (T10.1c). */
  const roleLabel = (w: Workspace) => (w.limited ? 'Limited access' : w.role);

  /** Where new items go: the selected folder, the selected host's folder, else the top level. */
  function parentOfSelection(): string | null {
    if (selected?.kind === 'folder') return selected.folder!.ancestorOnly ? null : selected.folder!.id;
    if (selected?.kind === 'host') return selected.host!.folderId;
    return null;
  }

  function where(parent: string | null, host: boolean): string {
    if (parent && model) return `in ${model.pathOf(parent).join(' / ')}`;
    return host ? 'outside any folder' : 'at the top level';
  }

  function begin(e: Edit) {
    edit = e;
    editError = '';
    name = e.mode === 'rename' ? e.row.label : '';
  }

  function close() {
    if (!busy) edit = null;
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (!edit || !model || !current || busy) return;
    const m = model;
    const ws = current.id;
    busy = true;
    editError = '';
    const err = await apply(m, ws, edit);
    busy = false;
    if (err) {
      editError = err;
      return;
    }
    edit = null;
  }

  /** Runs the edit; answers its error text, or '' after the tree is updated. */
  async function apply(m: TreeModel, ws: string, e: Edit): Promise<string> {
    if (e.mode === 'new-folder') {
      const res = await createFolder(api, ws, name, e.parent);
      if (!res.ok) return errorText(res);
      if (e.parent) m.setExpanded(folderKey(e.parent), true);
      await refresh(m);
      selectKey(m, folderKey(res.data.id));
    } else if (e.mode === 'rename') {
      const r = e.row;
      const res =
        r.kind === 'folder'
          ? await renameFolder(api, ws, r.folder!.id, name)
          : await renameHost(api, ws, r.host!.id, name);
      if (!res.ok) return errorText(res);
      await refresh(m);
      selectKey(m, r.key);
    } else if (e.mode === 'delete') {
      const r = e.row;
      const res = r.kind === 'folder' ? await deleteFolder(api, ws, r.folder!.id) : await deleteHost(api, ws, r.host!.id);
      if (!res.ok) return errorText(res);
      if (selected?.key === r.key) choose(null);
      await refresh(m);
    }
    return '';
  }

  /** Copies a host, then selects the copy and says what is left to do. */
  async function duplicate(h: Host) {
    const m = model;
    const ws = current;
    if (!m || !ws || !editable || moveBusy) return;
    moveError = '';
    moveBusy = true;
    duplicating = true;
    const res = await duplicateHost(api, ws.id, h.id);
    duplicating = false;
    moveBusy = false;
    if (model !== m) return;
    if (!res.ok) {
      moveError = errorText(res);
      return;
    }
    await hostCreated(res.data, false);
    created = { ...res.data, copyOf: h.name };
  }

  /** After the New host dialog created a host: show it in the tree, select it, and list its next steps. */
  async function hostCreated(h: CreatedHost, another: boolean) {
    const m = model;
    if (!m) return;
    const group = h.folderId ? folderKey(h.folderId) : unfiledKey;
    m.setExpanded(group, true);
    await refresh(m);
    await m.loadHosts(group);
    selectKey(m, hostKey(group, h.id));
    created = h;
    showDetail();
    if (!another) edit = null;
  }

  /** Folders with their paths, for the New host dialog's folder choice. */
  const folderChoices = $derived.by(() => {
    const m = model;
    if (!m) return [];
    return m.folders.map((f) => ({ id: f.id, path: m.pathOf(f.id) })).sort((a, b) => a.path.join(' / ').localeCompare(b.path.join(' / ')));
  });

  /** Hosts the tree has loaded, for the jump host choice. */
  const loadedHosts = $derived.by(() => {
    const seen = new Map<string, string>();
    for (const list of Object.values(model?.lists ?? {})) for (const h of list.hosts) seen.set(h.id, h.name);
    return [...seen].map(([id, name]) => ({ id, name })).sort((a, b) => byHostName(a.name, b.name));
  });

  /** Raised when the tree was read again. */
  let treeReads = $state(0);
  /** The open workspace holds no host at all, so the middle says how to add one (R0.18). */
  let noHosts = $state(false);
  $effect(() => {
    const m = model;
    void treeReads;
    const look = !!m && editable && m.folders.length === 0;
    untrack(() => {
      noHosts = false;
      if (!m || !look) return;
      void listHosts(api, m.workspace, { unfiled: true }, null, 1).then((res) => {
        if (model === m) noHosts = res.ok && res.data.hosts.length === 0;
      });
    });
  });

  async function refresh(m: TreeModel) {
    const err = await m.reload();
    treeReads++;
    if (model === m) treeError = err;
  }

  function selectKey(m: TreeModel, key: string) {
    if (model !== m) return;
    selected = m.rows.find((r) => r.key === key) ?? null;
    if (current) writeURL(current.id, selected);
  }

  function renameRow(r: Row) {
    if (editable) begin({ mode: 'rename', row: r });
  }

  function deleteRow(r: Row) {
    if (editable) begin({ mode: 'delete', row: r });
  }

  const movedOf = (r: Row): Moved => (r.kind === 'folder' ? { folder: r.folder!.id } : { host: r.host!.id });

  /** Ctrl+Shift+M or the toolbar: pick a destination, then the same preview as a drop. */
  function startMove(r: Row) {
    if (!editable || moveBusy || (r.kind !== 'folder' && r.kind !== 'host')) return;
    moveError = '';
    moving = { row: r, step: { phase: 'pick' } };
  }

  function dropMove(r: Row, dest: string | null) {
    if (!editable || moveBusy) return;
    moveError = '';
    void preview(r, dest);
  }

  /**
   * Reads the resolved settings of the item and the destination from the
   * server and lists what the move changes. A move that changes nothing is
   * sent at once.
   */
  async function preview(r: Row, dest: string | null) {
    if (!model || !current) return;
    const m = model;
    const ws = current.id;
    const moved = movedOf(r);
    moveBusy = true;
    const [item, target, actions] = await Promise.all([
      resolvedSettings(api, ws, moved),
      dest ? resolvedSettings(api, ws, { folder: dest }) : Promise.resolve(null),
      dest ? Promise.resolve(null) : getBmcActions(api, ws),
    ]);
    moveBusy = false;
    if (model !== m) return;
    const failed = !item.ok ? item : target && !target.ok ? target : actions && !actions.ok ? actions : null;
    if (failed) {
      moving = { row: r, step: { phase: 'preview', dest, changes: [], error: errorText(failed) } };
      return;
    }
    if (!item.ok) return;
    const changes = inheritedChanges(moved, item.data, target?.ok ? target.data : null, (id) => m.hostName(id), !!actions?.ok && actions.data);
    if (changes.length === 0) {
      moving = null;
      await send(r, dest);
      return;
    }
    moving = { row: r, step: { phase: 'preview', dest, changes, error: '' } };
  }

  /**
   * Move on a preview: reads both settings again first. If what the move
   * changes is no longer what the preview showed, the new preview is shown
   * and nothing is sent (T2.4b follow-up; the server still enforces T45).
   * A preview that could not be read ("Move anyway") is sent as it is.
   */
  async function confirmMove(r: Row, step: Extract<MoveStep, { phase: 'preview' }>) {
    if (!model || !current || moveBusy) return;
    if (step.error) {
      await send(r, step.dest);
      return;
    }
    const m = model;
    const ws = current.id;
    const moved = movedOf(r);
    const dest = step.dest;
    moveBusy = true;
    const [item, target, actions] = await Promise.all([
      resolvedSettings(api, ws, moved),
      dest ? resolvedSettings(api, ws, { folder: dest }) : Promise.resolve(null),
      dest ? Promise.resolve(null) : getBmcActions(api, ws),
    ]);
    moveBusy = false;
    if (model !== m || moving?.row !== r) return;
    const failed = !item.ok ? item : target && !target.ok ? target : actions && !actions.ok ? actions : null;
    if (failed || !item.ok) {
      moving = { row: r, step: { phase: 'preview', dest, changes: [], error: failed ? errorText(failed) : '' } };
      return;
    }
    const changes = inheritedChanges(moved, item.data, target?.ok ? target.data : null, (id) => m.hostName(id), !!actions?.ok && actions.data);
    // A move that now changes nothing needs no second look.
    if (changes.length > 0 && !sameChanges(changes, step.changes)) {
      moving = { row: r, step: { phase: 'preview', dest, changes, error: '', stale: true } };
      return;
    }
    await send(r, dest);
  }

  /** Sends the move; a refusal is shown next to the tree, which stays as it was. */
  async function send(r: Row, dest: string | null) {
    if (!model || !current || moveBusy) return;
    const m = model;
    const ws = current.id;
    moveBusy = true;
    const res =
      r.kind === 'folder' ? await moveFolder(api, ws, r.folder!.id, dest) : await moveHost(api, ws, r.host!.id, dest);
    moveBusy = false;
    moving = null;
    if (model !== m) return;
    if (!res.ok) {
      moveError = errorText(res);
      return;
    }
    if (dest) m.setExpanded(folderKey(dest), true);
    if (r.kind === 'host') {
      const group = dest ? folderKey(dest) : unfiledKey;
      m.setExpanded(group, true);
      await refresh(m);
      await m.loadHosts(group);
      selectKey(m, hostKey(group, r.host!.id));
    } else {
      await refresh(m);
      selectKey(m, folderKey(r.folder!.id));
    }
  }

  function closeMove() {
    if (!moveBusy) moving = null;
  }

  let paletteOpen = $state(false);
  /** Opened from the new tab menu: the host picked there opens, not only shows. */
  let paletteOpens = false;

  /** The open workspace's macros (T9.5), the Macros panel, and the macro being sent. */
  let macros = $state<MacroStore | null>(null);
  let macroPanel = $state(false);
  let sendingMacro = $state<Macro | null>(null);
  // What was read and confirmed in its dialog was for the terminal in front
  // then: with another one in front, after the window got narrow for example,
  // the dialog closes (T214).
  let macroPane: { id: number | undefined } | null = null;
  $effect(() => {
    const open = !!sendingMacro;
    const id = focusedPane?.id;
    untrack(() => {
      if (!open) macroPane = null;
      else if (!macroPane) macroPane = { id };
      else if (macroPane.id !== id) {
        sendingMacro = null;
        tabs.notice = 'Another terminal is in front now, so the macro was not sent.';
      }
    });
  });

  /** The workspace whose users may ask the assistant (R0.12), while it is on. */
  let assistantIn = $state('');
  /** The workspace whose assistant the server says is off, for the hint to who can set it up. */
  let assistantOffIn = $state('');
  const assistantHint = $derived(!teamId && !!current && assistantOffIn === current.id && (desktop || (shell?.instanceAdmin() ?? false)));
  let hinting = $state(false);
  let tabsArea = $state<HTMLElement>();
  const assistantOn = $derived(canConnect && !!current && assistantIn === current.id);
  async function readAssistant(ws: string) {
    const on = await assistantEnabled(api, ws);
    if (current?.id !== ws) return;
    assistantIn = on ? ws : '';
    assistantOffIn = on === false ? ws : '';
  }
  /** What the open assistant panel started with. */
  let asking = $state.raw<{ workspace: string; hosts: { id: string; name: string }[]; text: string } | null>(null);
  /** A command the assistant's panel hands to the macro editor. */
  let macroPrefill = $state('');

  /** The chosen hosts, else the selected one, else the focused terminal's. */
  function assistantHosts(): { id: string; name: string }[] {
    if (chosen.size > 0) return [...chosen.ids].map((id) => ({ id, name: model?.hostName(id) ?? id }));
    if (selected?.kind === 'host' && selected.host) return [{ id: selected.host.id, name: selected.host.name }];
    const p = focusedPane;
    return p && p.hostId && p.kind !== 'local' && p.workspace === current?.id ? [{ id: p.hostId, name: p.hostName }] : [];
  }
  function askAssistant() {
    if (current && assistantOn) asking = { workspace: current.id, hosts: assistantHosts(), text: '' };
  }
  function explain(p: Pane, text: string) {
    // A pane of another workspace asks there, about its own host only.
    const hosts = p.hostId && p.kind !== 'local' ? [{ id: p.hostId, name: p.hostName }] : [];
    asking = { workspace: p.workspace, hosts, text };
  }

  // The panel carries text into an editor the user could open anyway; the
  // editor's own preview and confirmations stay. Nothing runs from here.
  function assistantRun(command: string, hostIds: string[]) {
    const ws = current;
    if (!ws) return;
    asking = null;
    handOff({ workspace: ws.id, command });
    const q = new URLSearchParams({ w: ws.id });
    for (const id of hostIds) q.append('host', id);
    void goto(`/runs?${q}`);
  }
  async function assistantMacro(body: string) {
    asking = null;
    // The panel gives the focus back before the editor takes it.
    await tick();
    macroPrefill = body;
    macroPanel = true;
  }
  function assistantRunbook(yaml: string) {
    if (!current) return;
    asking = null;
    handOffRunbook(current.id, yaml);
    openRunbooks();
  }

  /**
   * Where a macro's text can go: the focused terminal pane of this
   * workspace, this window's broadcast group in it, or Run Command. The
   * send dialog shows the final text before any of them.
   */
  const sendTargets = $derived.by((): SendTargets => {
    const ws = current;
    const p = focusedPane;
    let pane: SendTargets['pane'] = null;
    // A Telnet pane takes a macro's text as typed input too (T9.7).
    // A serial pane gets no macros: a port without a host has no prod check.
    if (ws && p && p.kind !== 'sftp' && p.kind !== 'serial' && p.workspace === ws.id && !fleet && tabs.sessions.get(p.id)?.phase === 'connected') {
      const ins = tabs.inserters.get(p.id);
      if (ins)
        pane = {
          hostName: p.kind === 'local' ? `${p.hostName} (this computer)` : p.hostName,
          environment: p.environment,
          live: tabs.broadcast.modeOf(p.id) === 'live',
          bracketedPaste: () => ins.bracketedPaste(),
          insert: (text, run, linesConfirmed) => ins.insert(text, run, linesConfirmed),
        };
    }
    const b = tabs.broadcast;
    const joined = b.joined;
    const groupId = b.id;
    const groupWs = b.workspace;
    const group: SendTargets['group'] =
      ws && groupId !== null && groupWs === ws.id && joined.length > 0
        ? {
            joined: joined.length + b.locals.length,
            hasProd: joined.some((id) => tabs.pane(id)?.environment === 'prod'),
            send: (line, macro, confirmDestructive) => b.sendLine(api, groupWs, { group: groupId, line, secret: false, confirmDestructive, macro }),
          }
        : null;
    const name = sendingMacro?.name ?? '';
    const run: SendTargets['run'] = ws && canRunFleet ? (command, ref) => runCommand(selected, { command, ref, name }) : null;
    return { pane, group, run, openTerminals: tabs.panes.length };
  });

  /** The macros the bar shows: none while it is hidden or there are none. */
  const macroBarStore = $derived(
    canConnect && settings.macroBar && macros?.phase === 'ready' && macros.macros.length > 0 ? macros : null,
  );

  /** The terminal a recording would start in: the focused one, connected. */
  const recordable = $derived.by(() => {
    const p = focusedPane;
    if (!canConnect || macros?.phase !== 'ready' || !p || (p.kind !== 'terminal' && p.kind !== 'telnet')) return null;
    // A recording is saved as this workspace's macro, so it is of its terminals only.
    if (p.workspace !== current?.id) return null;
    return tabs.recorder.pane === null && tabs.sessions.get(p.id)?.phase === 'connected' ? p : null;
  });
  function record() {
    const p = recordable;
    if (!p || !tabs.recorder.start(p.id)) return;
    showPane(p);
  }
  // Stop opens the editor with what was recorded.
  $effect(() => {
    if (tabs.recorder.result && active) untrack(() => (macroPanel = true));
  });

  /**
   * A shortcut or a pinned button (Decision 7): it never runs a macro. A
   * one-line snippet the user need not review again is typed into the
   * focused pane without Enter; anything else opens the send dialog.
   */
  function useMacro(m: Macro) {
    const pane = sendTargets.pane;
    if (macros && isSnippet(m) && linesOf(m.body).length === 1 && !macros.needsReview(m) && pane && !pane.live && pane.insert(m.body, false) === 'sent') return;
    sendingMacro = m;
  }
  /** The open export or import dialog (T6.1e); import is offered only to members who may edit. */
  let transfer = $state<'export' | 'import' | 'host-keys' | null>(null);

  /** Ctrl+K or Cmd+K opens the palette, unless another dialog is open. */
  /** Whether something lies over the terminals: a dialog, or the password form. */
  const covered = () => !!grid?.closest('[hidden]') || dialogOpen();
  function globalKey(event: KeyboardEvent) {
    if (!active) return;
    const m = macroOfKey(event);
    if (m) {
      event.preventDefault();
      if (!covered() && !edit && !moving && !bulk && !paletteOpen && !transfer && !macroPanel && !sendingMacro && !asking) useMacro(m);
      return;
    }
    if (isTabShortcut(event)) {
      if (!covered() && !edit && !moving && !bulk && !paletteOpen && !transfer && !asking && !telnetConfirm && !serialPicker && !serialConfirm && !rdp) tabKey(event);
      return;
    }
    if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey || event.key.toLowerCase() !== 'k') return;
    if (!model || grid?.closest('[hidden]') || edit || moving || bulk || transfer || macroPanel || sendingMacro || asking || telnetConfirm || serialPicker || serialConfirm || rdp) return;
    event.preventDefault();
    paletteOpen = true;
  }

  /** The palette's actions: only those the caller's role can take. */
  const actions = $derived.by((): Action[] => {
    const out: Action[] = [];
    const h = selected?.kind === 'host' ? selected.host : null;
    // The environment the detail panel resolved for this very host; until
    // it has, nothing that depends on it is offered (the SSH and BMC lists
    // are empty then too).
    const envKnown = !!h && !!ssh && ssh.hostId === h.id;
    const env = envKnown ? ssh!.environment : null;
    if (h && canConnect) {
      out.push({ id: 'page', label: `Open host page of ${h.name}`, icon: LayoutDashboard, run: () => void openHostPage(h) });
      for (const e of selectedSsh) {
        const label = selectedSsh.length === 1 ? `Open terminal on ${h.name}` : `Open terminal on ${h.name} (${addr(e)})`;
        out.push({ id: `terminal:${e.id}`, label, icon: Terminal, run: () => openTerminal(h, env, e) });
        const files = selectedSsh.length === 1 ? `Open files on ${h.name}` : `Open files on ${h.name} (${addr(e)})`;
        out.push({ id: `files:${e.id}`, label: files, icon: FolderOpen, run: () => openTerminal(h, env, e, 'sftp') });
      }
      for (const e of selectedSsh) {
        const label = selectedSsh.length === 1 ? `Server tools of ${h.name}` : `Server tools of ${h.name} (${addr(e)})`;
        out.push({ id: `tools:${e.id}`, label, icon: Wrench, run: () => openTerminal(h, env, e, 'tools') });
      }
      // Telnet (T9.7): every label says it is unencrypted; prod asks first.
      for (const t of envKnown ? selectedTelnet : []) {
        out.push({ id: `telnet:${t.id}`, icon: Unplug, label: `Open Telnet (unencrypted) to ${telnetAddr(t)} on ${h.name}`, run: () => openTelnet(h, env, t) });
      }
      for (const e of selectedPanels) {
        const label = selectedPanels.length === 1 ? `Open BMC panel of ${h.name}` : `Open BMC panel of ${h.name} (${addr(e)})`;
        out.push({ id: `panel:${e.id}`, label, icon: Monitor, run: () => requestPanel(h, env, e) });
      }
      for (const e of selectedRemote) {
        const what = e.kind === 'vnc' ? 'VNC' : 'Remote Desktop';
        const label = `Open ${what} on ${h.name}${selectedRemote.length === 1 ? '' : ` (${addr(e)})`}`;
        out.push({ id: `${e.kind}:${e.id}`, label, icon: e.kind === 'vnc' ? ScreenShare : AppWindow, run: () => openRemote(h, env, e) });
      }
      // The keyboard way to put another host beside the focused pane.
      const at = focusedPane;
      if (at && current && tabs.canSplit(tabs.tabOf(at.id))) {
        for (const e of selectedSsh) {
          const ws = current.id;
          const label = `Open terminal on ${h.name}${selectedSsh.length === 1 ? '' : ` (${addr(e)})`} beside ${at.hostName}`;
          const target = { workspace: ws, hostId: h.id, hostName: h.name, environment: env, endpointId: e.id, endpoint: addr(e) };
          out.push({
            id: `split:${e.id}`,
            icon: Columns2,
            label,
            run: () => {
              showTabs();
              if (tabs.split(at.id, 'right', target)) noteRecent(ws, h.id);
            },
          });
        }
      }
    }
    if (h) {
      out.push({ id: 'favorite', icon: model?.isFavorite(h.id) ? StarOff : Star, label: `${model?.isFavorite(h.id) ? 'Remove' : 'Add'} ${h.name} ${model?.isFavorite(h.id) ? 'from' : 'to'} favourites`, run: () => void toggleFavorite(h) });
    }
    if (desktop && canConnect) out.push({ id: 'serial', label: 'Open serial console…', icon: Cable, run: () => (serialPicker = true) });
    // A split tab's panes back into their own tabs (R0.14 A7), still connected.
    const split = focusedPane;
    if (split && tabs.maximized === null && tabs.isSplit(split.id)) {
      const tab = tabs.tabOf(split.id)!.id;
      out.push({ id: 'own-tab', icon: Columns2, label: `Move to own tab: pane on ${split.hostName || 'the empty pane'}`, run: () => ((fleet = null), void tabs.movePaneOut(split.id)) });
      out.push({ id: 'unsplit', icon: Columns2, label: 'Unsplit all', run: () => ((fleet = null), void tabs.unsplit(tab)) });
    }
    // The local terminal (R0.11): only while it is on, in the desktop app.
    if (shellsHere) {
      const at = focusedPane;
      for (const s of shellsHere.shells) {
        out.push({ id: `local:${s.id}`, label: `Open local terminal: ${s.label}`, icon: SquareTerminal, run: () => openLocal(s) });
        if (at && at.kind !== 'empty' && tabs.canSplit(tabs.tabOf(at.id))) {
          out.push({ id: `local-split:${s.id}`, label: `Open local terminal: ${s.label} beside ${at.hostName}`, icon: Columns2, run: () => openLocal(s, { beside: at.id }) });
        } else if (at?.kind === 'empty') {
          out.push({ id: `local-fill:${s.id}`, label: `Open local terminal: ${s.label} in the empty pane`, icon: SquareTerminal, run: () => openLocal(s, { fill: at.id }) });
        }
      }
    }
    if (editable) {
      out.push({ id: 'new-host', label: 'New host', icon: Server, run: () => begin({ mode: 'new-host', parent: parentOfSelection() }) });
      out.push({ id: 'new-folder', label: 'New folder', icon: FolderPlus, run: () => begin({ mode: 'new-folder', parent: parentOfSelection() }) });
      const r = selected;
      if (h) out.push({ id: 'duplicate', icon: Copy, label: `Duplicate host ${h.name}`, run: () => void duplicate(h) });
      if (chosen.size > 0) out.push({ id: 'bulk', icon: ListChecks, label: `Edit ${chosen.size} chosen hosts…`, run: editChosen });
      if (r && renamable) out.push({ id: 'move', icon: FolderInput, label: `Move ${kindWord(r)} ${r.label} to…`, run: () => startMove(r) });
    }
    const src = selectedFleet;
    if (src) out.push({ id: 'fleet', icon: Activity, label: `Show hardware status of ${src.kind === 'unfiled' ? 'Unfiled' : src.name}`, run: () => (fleet = src) });
    const ws = current;
    const goPage = (href: string) => () => goto(`${href}?${new URLSearchParams({ w: ws!.id })}`);
    if (ws) out.push({ id: 'overview', label: 'Open the host status of all hosts', icon: pages.overview.icon, run: goPage(pages.overview.href) });
    if (ws && ws.role === 'admin' && !ws.limited) out.push({ id: 'alerts', label: 'Open alerts', icon: pages.alerts.icon, run: goPage(pages.alerts.href) });
    if (ws && canRunFleet) out.push({ id: 'schedules', label: 'Open schedules', icon: pages.schedules.icon, run: goPage(pages.schedules.href) });
    if (ws) out.push({ id: 'credentials', label: 'Open credential profiles', icon: KeyRound, run: () => goto(`/credentials?${new URLSearchParams({ w: ws.id })}`) });
    if (ws) out.push({ id: 'recordings', label: 'Open recordings', icon: pages.recordings.icon, run: goPage(pages.recordings.href) });
    if (ws) out.push({ id: 'export', icon: Download, label: `Export workspace ${ws.name}…`, run: () => (transfer = 'export') });
    if (ws && editable) out.push({ id: 'import', icon: Upload, label: `Import hosts into ${ws.name}…`, run: () => (transfer = 'import') });
    if (ws?.role === 'admin') out.push({ id: 'host-keys', icon: KeyRound, label: `Import host keys into ${ws.name}…`, run: () => (transfer = 'host-keys') });
    if (ws && editable) out.push({ id: 'discovery', label: 'Discover devices', icon: Radar, run: () => goto(`/discovery?${new URLSearchParams({ w: ws.id })}`) });
    if (ws && canRunFleet) {
      const r = selected;
      const on = r && (r.kind === 'host' || r.kind === 'folder' || r.kind === 'smart') ? ` on ${r.label}` : '';
      out.push({ id: 'run-command', icon: SquareTerminal, label: `Run command${on}…`, run: () => runCommand(r) });
      out.push({ id: 'runbooks', label: 'Open runbooks', icon: BookOpen, run: openRunbooks });
      // MultiExec (T9.4): the picker starts with the focused pane chosen.
      if (tabs.panes.some((p) => p.kind === 'terminal')) {
        const at = focusedPane;
        out.push({ id: 'broadcast', label: 'Broadcast to terminals…', icon: Radio, run: () => tabs.broadcast.pick(at?.kind === 'terminal' ? [at.id] : []) });
      }
    }
    if (ws && macros?.phase === 'ready') {
      out.push({ id: 'macros', label: 'Macros…', icon: Braces, run: () => (macroPanel = true) });
      for (const m of macros.macros) out.push({ id: `macro:${m.id}`, icon: Send, label: `Send macro ${m.name}…`, run: () => (sendingMacro = m) });
    }
    if (assistantOn) out.push({ id: 'assistant', label: 'Ask the assistant…', icon: Sparkles, run: askAssistant });
    out.push({ id: 'theme', label: themeSwitchLabel(otherScheme()), icon: otherScheme() === 'light' ? Sun : Moon, run: () => void settings.update({ theme: toggleTheme() }) });
    if (shell) out.push({ id: 'logout', label: desktop ? 'Lock (seal the vault)' : 'Log out', icon: desktop ? Lock : LogOut, run: shell.logout });
    for (const w of workspaces) {
      if (w.id !== current?.id) out.push({ id: `ws:${w.id}`, icon: ArrowLeftRight, label: `Switch to workspace ${w.name} (${roleLabel(w)})`, run: () => void open(w) });
    }
    return out;
  });

  /** Closes the palette, then runs what was chosen once it has returned focus. */
  async function fromPalette(run: () => void | Promise<void>) {
    paletteOpen = false;
    await tick();
    await run();
  }

  function focusRow(key: string) {
    document.querySelector<HTMLElement>(`.lr-tree [data-key="${CSS.escape(key)}"]`)?.focus();
  }

  /** Selects a row of the tree (opened down to it) and moves focus there. */
  async function selectInTree(m: TreeModel, key: string, fallback?: Row, focus = true) {
    const row = m.rows.find((r) => r.key === key) ?? fallback;
    if (!row) return;
    choose(row);
    await tick();
    if (focus) focusRow(key);
  }

  /** A palette host: open its folder (or Unfiled) and select it there. */
  /** A host's row under its folder, also while the tree does not show it. */
  function rowOf(h: Host): Row {
    const group = h.folderId ? folderKey(h.folderId) : unfiledKey;
    return { key: hostKey(group, h.id), kind: 'host', label: h.name, level: 1, posinset: 1, setsize: 1, parentKey: group, expandable: false, expanded: false, host: h, group };
  }

  async function goToHost(h: Host, focus = true) {
    if (!model) return;
    const m = model;
    const gen = ++selectGen;
    reveal(m, h.folderId);
    const group = h.folderId ? folderKey(h.folderId) : unfiledKey;
    await m.showHosts(group);
    if (model !== m || gen !== selectGen) return;
    // A host beyond the folder's first page is not in the tree; its detail still opens.
    const row = rowOf(h);
    await selectInTree(m, row.key, row, focus);
  }

  /** A match of the find field: opened like a click in the tree. */
  function openFound(h: Host) {
    // First, while the click still allows a new tab.
    void connect(h);
    void goToHost(h, false);
  }

  function goToFolder(f: Folder) {
    if (!model) return;
    reveal(model, f.parentId);
    void selectInTree(model, folderKey(f.id));
  }

  function goToSmart(s: SmartFolder) {
    if (!model) return;
    model.setExpanded(smartRootKey, true);
    void selectInTree(model, smartKey(s.id));
  }

  const kindWord = (r: Row) => (r.kind === 'folder' ? 'folder' : 'host');

  void start();
</script>

{#snippet macroBar(store: MacroStore)}
  <ButtonBar
    {store}
    onUse={useMacro}
    onPanel={() => (macroPanel = true)}
    place={settings.macroBarPlacement}
    onMove={(place) => void settings.update({ macroBarPlacement: place })}
    onHide={() => void settings.update({ macroBar: false })}
    onRecord={recordable ? record : undefined}
  />
{/snippet}

{#snippet tabSection(page: HostPage)}
  {@const files = page.section === 'files'}
  {@const others = mixed(shownPages, tabs)}
  {@const front = sectionTabs.find((t) => t.id === tabs.active)}
  {@const reachable = shownPages.filter((p) => p.endpointId)}
  {@const empty = sectionTabs.length === 0}
  <div class="section-head">
    <h2 class="heading-2">{files ? 'Files' : 'Terminal'}</h2>
    {#if !empty}
      {#if reachable.length > 1}
        <MenuButton label={files ? 'New files tab' : 'New terminal'} items={newTabItems} />
      {:else}
        <Button disabled={!reachable.length} disabledReason="This host has no SSH address." onclick={() => openOnPages(files ? 'sftp' : 'ssh')}>
          {files ? 'New files tab' : 'New terminal'}
        </Button>
      {/if}
      {#if !files}
        <Button
          disabled={!front || !focusedPane || !tabs.canSplit(front)}
          disabledReason={front ? 'A tab holds at most 8 panes.' : 'Open a terminal first.'}
          onclick={() => focusedPane && void splitPane(focusedPane, 'right')}>Split</Button
        >
      {/if}
      <p class="small">{files ? 'Files stay open' : 'Terminals stay connected'} while you use the other sections.</p>
    {/if}
    {#each others as t (t.id)}
      <p class="small">
        Another tab holds {side ? 'one of these hosts' : 'this host'}, too, with panes of other hosts or over another address.
        <Button variant="ghost" onclick={() => (showTabs(), (tabs.active = t.id))}>Show it</Button>
      </p>
    {/each}
  </div>
  {#if empty}
    <div class="empty-state">
      <EmptyState icon={files ? FolderOpen : Terminal} text={files ? 'No files open' : 'No terminal open'}>
        {#if !reachable.length}
          {side ? 'These hosts have' : 'This host has'} no SSH address in Lumarack.
        {:else if files}
          Browse, copy and edit the files of {reachable.map((p) => p.hostName).join(' and ')}.
        {:else}
          A shell on {reachable.map((p) => p.hostName).join(' and ')}. It stays connected while you use the other sections.
        {/if}
        {#if tabs.notice}<span class="lr-field__error" role="alert">{tabs.notice}</span>{/if}
        {#snippet action()}
          {#if reachable.length}
            <Button variant="primary" onclick={() => openOnPages(files ? 'sftp' : 'ssh')}>
              {files ? 'Open files' : 'Open terminal'}{reachable.length > 1 ? ' on both' : ''}
            </Button>
          {:else}
            <Button onclick={() => void addEndpoint({ id: page.hostId, name: page.hostName, folderId: hostFolder(page.hostId) } as Host)}>Add SSH address</Button>
          {/if}
        {/snippet}
      </EmptyState>
    </div>
  {/if}
{/snippet}

{#snippet macroTools()}
  <!-- The macro bar has its own Record button. -->
  {#if recordable && !macroBarStore}
    <Button variant="ghost" title="Record a macro in the focused terminal" onclick={record}>{#snippet icon()}<CircleDot />{/snippet}<span class="lr-toolbar__text">Record macro</span></Button>
  {/if}
  {#if canConnect && macros?.phase === 'ready' && !macroBarStore}
    <Button variant="ghost" title="Send, write and import macros" onclick={() => (macroPanel = true)}>{#snippet icon()}<Braces />{/snippet}<span class="lr-toolbar__text">Macros</span></Button>
    {#if !settings.macroBar && macros.macros.length > 0}
      <Button variant="ghost" onclick={() => void settings.update({ macroBar: true })}>{#snippet icon()}<PanelBottom />{/snippet}Show macro bar</Button>
    {/if}
  {/if}
{/snippet}

<!-- A drag that ends anywhere ends the host drag, even if the tree row is gone. -->
<svelte:window onkeydown={globalKey} ondragend={() => (dragHost = null)} ondrop={() => (dragHost = null)} />

<main class="workspace" class:hosting={!!hostPage} class:side class:tree-closed={hidden.tree} class:detail-closed={hidden.detail} bind:this={grid}>
  <!-- A host page covers the workspace: the rest stays mounted, unseen. -->
  {#if hostPage}
    {@const page = hostPage}
    <div class="hp page-head">
      <OpenHosts pages={hostPages} onBack={() => void allHosts()} onAdd={() => (choosingHost = 'open')} onBeside={() => (choosingHost = 'beside')} />
    </div>
    {#each shownPages as p, i (p.id)}
      <div class="hp page-title" class:right={i > 0}>
        <HostHeader page={p} visible={active} bind:asking={() => askingSudo === p.id, (on) => (askingSudo = on ? p.id : null)} />
      </div>
    {/each}
    <div class="hp page-nav"><HostNav {page} {side} onGo={(s) => goSection(page, s)} /></div>
  {/if}
  {#each hostPages.list as p (p.id)}
    {@const ws = workspaces.find((w) => w.id === p.workspace)}
    {#if ws}
      {@const h = { id: p.hostId, name: p.hostName, folderId: hostFolder(p.hostId) } as Host}
      {@const onShow = shownPages.includes(p)}
      <div class="page-body" class:hp={onShow && !pageTabs} class:right={side && p === shownPages[1]}>
        <HostPageBody
          page={p}
          workspace={ws}
          visible={active && onShow}
          askSudo={() => (askingSudo = p.id)}
          onShowHost={() => void showHostKey(p)}
          onAddEndpoint={() => void addEndpoint(h)}
          onOpenPanel={(e) => void panelFromPage(p, h, e)}
          onOpenDirect={(e) => void panelFromPage(p, h, e, true)}
          onRedfishChanged={() => void redfish?.refresh()}
        />
      </div>
    {/if}
  {/each}
  <nav class="pane tree" aria-label="Organization">
    {#if phase === 'loading'}
      <p class="empty small" role="status">Loading workspaces…</p>
    {:else if phase === 'failed'}
      <p class="lr-field__error" role="alert">{loadError}</p>
      <Button onclick={start}>Try again</Button>
    {:else if workspaces.length === 0}
      <h2 class="pane-title label">Organization</h2>
      <p class="empty small">No workspace yet.</p>
    {:else}
      <!-- With one workspace there is nothing to pick. -->
      {#if workspaces.length > 1 || current?.limited}
        <div class="lr-field picker">
          {#if workspaces.length > 1}
            <label class="lr-field__label" for="workspace-picker">Workspace</label>
            <select id="workspace-picker" class="lr-input" value={current?.id} onchange={pick}>
              {#each workspaces as w (w.id)}
                <option value={w.id}>{w.name} ({roleLabel(w)})</option>
              {/each}
            </select>
          {/if}
          {#if current?.limited}
            <p class="small muted">Limited access: you see only the folders an admin gave you.</p>
          {/if}
        </div>
      {/if}

      <TotpNotice workspace={current?.id} />

      <div class="actions" title={workspaces.length === 1 && current ? `Workspace: ${current.name}` : undefined}>
        {#if editable && model}
          <MenuButton label="Add" variant="primary" items={addItems}>{#snippet icon()}<Plus />{/snippet}</MenuButton>
        {/if}
        <MenuButton label="Tools" items={toolItems}>{#snippet icon()}<Wrench />{/snippet}</MenuButton>
      </div>

      {#if treeError}
        <p class="lr-field__error" role="alert">{treeError}</p>
        {#if !model && current}
          {@const ws = current}
          <Button onclick={() => open(ws)}>Try again</Button>
        {/if}
      {/if}

      {#if moveError}
        <p bind:this={moveAlert} class="lr-field__error" role="alert">{moveError}</p>
      {:else if moveBusy && !moving && !duplicating}
        <p class="empty small" role="status">Checking what the move changes…</p>
      {/if}

      {#if !model && !treeError}
        <p class="empty small" role="status">Loading folders…</p>
      {:else if model}
        {#key model}
          {@const openOnClick = settings.hostClick === 'terminal'}
          <HostFinder {model} onOpen={openFound} onPick={(h) => void goToHost(h, false)} onMenu={(h, at) => openMenu(rowOf(h), at)} revision={treeReads} {openOnClick}>
            <Tree
              {model}
              selected={selected?.key ?? null}
              onSelect={choose}
              onOpen={(r) => r.host && void connect(r.host)}
              {openOnClick}
              hasMenu={(r) => rowMenu(r).length > 0}
              onMenu={openMenu}
              {hasPanelButton}
              onOpenPanel={(r) => r.host && void connect(r.host, { kind: 'panel' })}
              onRename={editable ? renameRow : undefined}
              onDelete={editable ? deleteRow : undefined}
              onMove={editable ? startMove : undefined}
              onDrop={editable ? dropMove : undefined}
              onDragHost={canConnect ? (h) => (dragHost = h && tabs.tabs.length > 0 ? h : null) : undefined}
              status={redfish ? (id) => redfish!.byHost(id) : undefined}
              chosen={editable ? chosen : undefined}
            />
          </HostFinder>
        {/key}
        <!-- Below the tree: a bar above it would move the rows between two Ctrl+clicks. -->
        {#if editable}<BulkBar {chosen} onEdit={editChosen} />{/if}
      {/if}
    {/if}
  </nav>
  <PaneSeparator
    collapsed={hidden.tree}
    onCollapsed={(c) => hide('tree', c)}
    onWidth={(w) => grid?.style.setProperty('--tree-user', String(w))}
  />

  {#if fleet && current}
    {@const src = fleet}
    <section class="pane fleet" aria-label="Hardware status">
      {#key `${current.id}:${src.kind}:${src.kind === 'unfiled' ? '' : src.id}`}
        <Fleet
          workspace={current.id}
          source={src}
          status={redfish}
          currentHost={selected?.kind === 'host' ? (selected.host?.id ?? null) : null}
          onSelect={(h) => void goToHost(h)}
          onBack={backToTabs}
          chosen={editable ? chosen : undefined}
          onEditChosen={editChosen}
        />
      {/key}
    </section>
  {/if}
  <!-- Hidden, not destroyed, while the fleet table shows: open terminals stay connected. -->
  <section class="pane tabs" class:hp={pageTabs} class:open={tabs.tabs.length > 0 || pageTabs || hostPages.list.length > 0} aria-label="Tabs" hidden={!!fleet} bind:this={tabsArea}>
    {#if !hostPage && hostPages.list.length}<OpenHosts pages={hostPages} onAdd={() => (choosingHost = 'open')} />{/if}
    {#if pageTabs && hostPage}{@render tabSection(hostPage)}{/if}
    {#if notice}
      {@const n = notice}
      <div class="open-notice">
        <p class="body" role="status">{n.text}</p>
        {#if n.action}<Button onclick={n.action.run}>{n.action.label}</Button>{/if}
        <Button variant="ghost" aria-label="Dismiss" title="Dismiss" onclick={() => (notice = null)}>{#snippet icon()}<X />{/snippet}</Button>
      </div>
    {/if}
    {#if recovery && !hostPage}<RecoveryOffer {recovery} />{/if}
    {#if windows && !hostPage}<OtherWindows {windows} />{/if}
    {#if current && !hostPage}
      <LayoutBar layouts={saved} workspace={current.id} {tabs} {canConnect} hosts={canConnect ? paneHosts : undefined} area={tabsArea}>
        {#if assistantOn || assistantHint}
          <Button
            variant={assistantOn ? 'secondary' : 'ghost'}
            title={assistantOn ? 'Ask for a command, macro or runbook, or have text explained' : 'The assistant is not set up yet'}
            onclick={() => (assistantOn ? askAssistant() : (hinting = true))}>{#snippet icon()}<Sparkles />{/snippet}<span class="lr-toolbar__text">Assistant</span></Button
          >
        {/if}
      </LayoutBar>
    {/if}
    {#if tabs.tabs.length > 0}
      <!-- On a host page without a tab of its host only the message is there; the other tabs stay connected, unseen. -->
      <div class="tabs-area" hidden={pageTabs && sectionTabs.length === 0}>
      {#if macroBarStore && settings.macroBarPlacement === 'top'}
        {@render macroBar(macroBarStore)}
      {/if}
      <Terminals
        tools={macroTools}
        iconOf={(id) => icons.get(id)}
        hosts={canConnect ? paneHosts : undefined}
        {tabs}
        shown={active && !fleet && (!hostPage || (pageTabs && sectionTabs.length > 0))}
        only={pageTabs ? inSection : undefined}
        onHostPage={canConnect && !hostPage ? (p) => void openHostPage({ id: p.hostId, name: p.hostName }, p.endpointId, p.workspace) : undefined}
        {isShortcut}
        onShowHostKey={showHostKey}
        onSplit={splitPane}
        {dragHost}
        onDropHost={dropHost}
        move={popOut}
        onMoved={paneMoved}
        canBroadcast={canRunFleet}
        onReconnectTelnet={(p) => void reconnectTelnet(p)}
        onReconnectSerial={(p) => void reconnectSerial(p)}
        onReconnectLocal={(p) => void reconnectLocal(p)}
        onVncWindow={windows && !teamId ? (p) => void vncWindow(p) : undefined}
        onRdpClient={(p) => p.workspace === current?.id && openRdp(p.hostId, p.endpointId)}
        localItems={shellsHere ? localItems : undefined}
        newTabItems={canConnect || shellsHere ? newTabItems : undefined}
        onDuplicate={(id) => void duplicateTab(id)}
        onTools={canConnect && !hostPage ? toolsBeside : undefined}
        onExplain={assistantOn ? explain : undefined}
      />
      {#if macroBarStore && settings.macroBarPlacement === 'bottom'}
        {@render macroBar(macroBarStore)}
      {/if}
      </div>
    {:else if !hostPage}
      <div class="empty-state">
        {#if tabs.notice}<p class="body" role="status">{tabs.notice}</p>{/if}
        {#if phase === 'ready' && workspaces.length === 0}
          <FirstWorkspace onCreated={() => void start()} />
        {:else if noHosts}
          <EmptyState icon={pages.hosts.icon} text="Add your first host" heading>
            A server with SSH, a management card (BMC), or both. You can also import hosts from a file, ~/.ssh/config, PuTTY or MobaXterm, or let Lumarack look for
            devices in your network.
            {#snippet action()}
              <div class="first">
                <Button variant="primary" onclick={() => begin({ mode: 'new-host', parent: null })}>{#snippet icon()}<Plus />{/snippet}New host</Button>
                <Button onclick={() => (transfer = 'import')}>Import hosts…</Button>
                <Button onclick={() => current && void goto(`${pages.discovery.href}?${new URLSearchParams({ w: current.id })}`)}>Discover devices</Button>
              </div>
            {/snippet}
          </EmptyState>
        {:else}
        <EmptyState icon={pages.hosts.icon} text="No host open" heading>
          {#if !canConnect}
            Select a host in the tree to see its details.
          {:else if settings.hostClick === 'terminal'}
            Click a host in the tree to open its terminal or BMC panel.
          {:else}
            Double-click a host in the tree, or press Enter on it, to open its terminal or BMC panel.
          {/if}
        </EmptyState>
        {/if}
        {#if desktop && canConnect && model}
          <div class="empty-local">
            <MenuButton label="New tab" items={newTabItems}>{#snippet icon()}<Plus />{/snippet}</MenuButton>
          </div>
        {/if}
      </div>
    {/if}
  </section>

  <PaneSeparator
    side="detail"
    collapsed={hidden.detail}
    onCollapsed={(c) => hide('detail', c)}
    onWidth={(w) => grid?.style.setProperty('--detail-user', String(w))}
  />

  <aside class="pane detail" aria-label="Detail">
    {#if (selected?.kind === 'host' || selected?.kind === 'folder') && model && current}
      {@const m = model}
      {#if created && selected.host?.id === created.id}
        {@const c = created}
        <section class="next" aria-label="Next steps for {c.name}">
          <h2 class="label">Next steps for {c.name}</h2>
          {#if c.copyOf}
            <p class="small" role="status">
              Duplicated {c.copyOf}. Host keys and TLS pins are not copied: they must be confirmed again.
              {#if c.skippedProfiles}Credential profiles were not assigned, because only admins may assign them.{/if}
              {#if c.skippedJumpHost}The jump host was not copied, because you may not choose it: check how the copy is reached.{/if}
            </p>
          {/if}
          <ul class="small">
            {#if c.endpoints.length === 0}
              <li>Add an endpoint below to reach the host.</li>
            {/if}
            {#if c.endpoints.some((e) => e.kind === 'ssh')}
              {#if current.role === 'admin' && !current.limited}
                <li>Choose “Fetch key” below and confirm the host key. Until then nobody can connect.</li>
              {:else}
                <li>A workspace admin confirms the host key below. Until then nobody can connect.</li>
              {/if}
              <li>Then open a terminal, or the host page.</li>
            {/if}
            {#if c.endpoints.some((e) => e.kind === 'bmc' || e.kind === 'https')}
              <li>{current.role === 'admin' && !current.limited ? 'Fetch and confirm' : 'A workspace admin confirms'} the certificate of the BMC below. Until then no login is sent to it.</li>
            {/if}
          </ul>
          <Button variant="ghost" onclick={() => (created = null)}>Dismiss</Button>
        </section>
      {/if}
      {#key `${current.id}:${selected.key}:${visit}:${loginsChanged}`}
        <Detail
          bind:this={detail}
          visible={active}
          model={m}
          workspace={current}
          row={selected}
          onRename={renameRow}
          onDuplicate={editable && selected.host ? () => void duplicate(selected!.host!) : undefined}
          favorite={!!selected.host && m.isFavorite(selected.host.id)}
          onFavorite={selected.host ? () => void toggleFavorite(selected!.host!) : undefined}
          onChanged={() => refresh(m)}
          onOpenTerminal={canConnect && selected.host ? (e, env) => openTerminal(selected!.host!, env, e) : undefined}
          onOpenFiles={canConnect && selected.host ? (e, env) => openTerminal(selected!.host!, env, e, 'sftp') : undefined}
          onOpenTools={canConnect && selected.host ? (e, env) => openTerminal(selected!.host!, env, e, 'tools') : undefined}
          onOpenPage={canConnect && selected.host ? () => void openHostPage(selected!.host!) : undefined}
          onOpenPanel={canConnect && selected.host ? (e, env) => requestPanel(selected!.host!, env, e) : undefined}
          onOpenDirect={canConnect && selected.host ? (e, env) => requestPanel(selected!.host!, env, e, true) : undefined}
          onOpenRemote={canConnect && selected.host ? (e, env) => openRemote(selected!.host!, env, e) : undefined}
          onEndpoints={(hostId, endpoints, environment) => {
            ssh = { hostId, endpoints, environment };
            endpointsRead(hostId, endpoints);
          }}
          addEndpoint={addEndpointFor === selected.host?.id && !!addEndpointFor}
          onAddEndpointShown={() => (addEndpointFor = null)}
          form={formWanted && formWanted.key === selected.key ? formWanted.form : null}
          onFormShown={() => (formWanted = null)}
          {focusEndpoint}
          onFleet={selectedFleet ? () => (fleet = selectedFleet) : undefined}
          onRedfishChanged={() => void redfish?.refresh()}
          {telnetPolicy}
          onOpenTelnet={canConnect && selected.host ? (t, env) => openTelnet(selected!.host!, env, t) : undefined}
          onTelnetTargets={(hostId, targets) => (telnet = { hostId, targets })}
        />
      {/key}
    {:else if selected}
      <h2 class="display detail-name">{selected.label}</h2>
      {#if selectedFleet}
        {@const src = selectedFleet}
        <Button onclick={() => (fleet = src)}>{#snippet icon()}<Activity />{/snippet}Hardware status</Button>
      {/if}
      {#if canRunFleet && selected.kind === 'smart'}
        {@const r = selected}
        <Button onclick={() => runCommand(r)}>{#snippet icon()}<SquareTerminal />{/snippet}Run command on {r.label}</Button>
      {/if}
    {:else}
      <h2 class="pane-title label">Detail</h2>
      <p class="empty small">Nothing selected.</p>
    {/if}
  </aside>
</main>

{#if paletteOpen && model}
  <Palette
    {model}
    actions={actions.map((a) => ({ ...a, run: () => void fromPalette(a.run) }))}
    onHost={(h) => {
      const opens = paletteOpens;
      paletteOpens = false;
      void fromPalette(() => (opens ? newTab(h) : goToHost(h)));
    }}
    onFolder={(f) => fromPalette(() => goToFolder(f))}
    onSmart={(s) => fromPalette(() => goToSmart(s))}
    onClose={() => {
      paletteOpen = false;
      paletteOpens = false;
    }}
  />
{/if}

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
  {@const a = asking}
  {@const here = a.workspace === current?.id}
  <AssistantDialog
    workspace={a.workspace}
    hosts={a.hosts}
    text={a.text}
    onClose={() => (asking = null)}
    onRun={here && canRunFleet ? assistantRun : undefined}
    onMacro={here && canConnect && macros?.phase === 'ready' ? (body) => void assistantMacro(body) : undefined}
    onRunbook={here && current?.role === 'admin' && !current.limited ? assistantRunbook : undefined}
  />
{/if}

{#if macroPanel && macros}
  <Macros
    store={macros}
    canPersonal={canConnect}
    canShared={current?.role === 'admin'}
    recorded={tabs.recorder.result}
    prefill={macroPrefill}
    onRecordedDone={() => tabs.recorder.cancel()}
    onSend={(m) => {
      macroPanel = false;
      macroPrefill = '';
      sendingMacro = m;
    }}
    onClose={() => {
      tabs.recorder.cancel();
      macroPanel = false;
      macroPrefill = '';
    }}
  />
{/if}

{#if sendingMacro && macros}
  {#key sendingMacro.id}
    <SendDialog store={macros} macro={sendingMacro} targets={sendTargets} onClose={() => (sendingMacro = null)} />
  {/key}
{/if}

{#if menu}
  {#key menu}
    <Menu label="Actions for {menu.row.label}" items={menu.items} at={menu.at} onClose={() => (menu = null)} />
  {/key}
{/if}

{#if panel}
  {@const p = panel}
  {#key p.target}
  <PanelDialog
    hostName={p.target.hostName}
    address={addr(p.target.endpoint)}
    environment={p.target.environment}
    phase={p.phase}
    url={p.url}
    error={p.error}
    direct={p.target.direct}
    onShowPin={p.pin ? () => void showPin(p.target) : undefined}
    onConfirm={() => void launchPanel(p.target)}
    onDirect={p.target.direct || teamId ? undefined : () => void launchPanel({ ...p.target, direct: true })}
    onClose={() => (panel = null)}
  />
  {/key}
{/if}

{#if rdp && current?.id === rdp.ws}
  {@const r = rdp}
  <RdpDialog
    workspace={r.ws}
    hostId={r.hostId}
    endpointId={r.endpointId}
    onStarted={() => noteRecent(r.ws, r.hostId)}
    onClose={() => (rdp = null)}
  />
{/if}

{#if telnetConfirm}
  {@const c = telnetConfirm}
  {#key c}
  <TelnetConfirm
    hostName={c.target.hostName}
    environment={c.target.environment}
    address={c.target.endpoint}
    onConfirm={() => {
      // Read before clearing: c follows telnetConfirm.
      const run = c.run;
      telnetConfirm = null;
      run();
    }}
    onClose={cancelTelnet}
  />
  {/key}
{/if}

{#if serialPicker && current}
  <SerialPicker {api} workspace={current.id} loadHosts={loadSerialHosts} onOpen={(c, e) => void openSerial(c, e)} onClose={() => (serialPicker = false)} />
{/if}

{#if serialConfirm}
  {@const c = serialConfirm}
  <SerialConfirm
    hostName={c.pane.hostName}
    environment={c.pane.environment}
    port={c.port}
    onConfirm={() => {
      // Read before clearing: c follows serialConfirm.
      const run = c.run;
      serialConfirm = null;
      run();
    }}
    onClose={() => (serialConfirm = null)}
  />
{/if}

{#if relogin}
  {@const at = relogin}
  <LoginDialog
    {...at}
    onDone={(text) => {
      relogin = null;
      loginsChanged++;
      notice = { text: `${text} Reconnect to use it.` };
    }}
    onClose={() => (relogin = null)}
  />
{/if}

{#if transfer === 'export' && current}
  <ExportDialog workspace={current} onClose={() => (transfer = null)} />
{:else if transfer === 'host-keys' && current?.role === 'admin'}
  <HostKeysDialog workspace={current} onClose={() => (transfer = null)} />
{:else if transfer === 'import' && current && model && editable}
  {@const m = model}
  <ImportDialog workspace={current} model={m} onImported={() => void refresh(m)} onClose={() => (transfer = null)} />
{/if}

{#if moving && model && current}
  {@const mv = moving}
  {@const isAdmin = current.role === 'admin'}
  <MoveDialog
    {model}
    row={mv.row}
    step={mv.step}
    {isAdmin}
    busy={moveBusy}
    onPick={(dest) => preview(mv.row, dest)}
    onConfirm={() => mv.step.phase === 'preview' && confirmMove(mv.row, mv.step)}
    onClose={closeMove}
  />
{/if}

{#if bulk && current}
  <BulkEditDialog
    workspace={current}
    ids={bulk}
    folders={folderChoices.filter((f) => !model?.folder(f.id)?.ancestorOnly)}
    onApplied={(a, r) => void bulkApplied(a, r)}
    onClose={() => (bulk = null)}
  />
{/if}

{#if edit}
  {#if edit.mode === 'new-host' && current}
    <NewHostDialog
      workspace={current}
      folders={folderChoices}
      folderId={edit.parent}
      hosts={loadedHosts}
      hostName={(id) => model?.hostName(id)}
      {telnetPolicy}
      onCreated={hostCreated}
      onClose={() => (edit = null)}
    />
  {:else if edit.mode === 'delete'}
    {@const r = edit.row}
    <Dialog title="Delete {kindWord(r)} {r.label}?" onClose={close}>
      <form class="dialog-form" onsubmit={submit}>
        <p class="lr-dialog__body">
          {#if r.kind === 'folder'}Only an empty folder can be deleted.{/if}
          This cannot be undone.
        </p>
        {#if editError}<p class="lr-field__error" role="alert">{editError}</p>{/if}
        <div class="lr-dialog__actions">
          <Button onclick={close} disabled={busy}>Cancel</Button>
          <Button type="submit" variant="danger" disabled={busy}>Delete {r.label}</Button>
        </div>
      </form>
    </Dialog>
  {:else}
    {@const title =
      edit.mode === 'rename'
        ? `Rename ${kindWord(edit.row)} ${edit.row.label}`
        : `New folder ${where(edit.parent, false)}`}
    <Dialog {title} onClose={close}>
      <form class="dialog-form" onsubmit={submit}>
        <Input label="Name" name="name" required autocomplete="off" bind:value={name} error={editError} />
        <div class="lr-dialog__actions">
          <Button onclick={close} disabled={busy}>Cancel</Button>
          <Button type="submit" variant="primary" disabled={busy}>
            {edit.mode === 'rename' ? 'Rename' : 'Create'}
          </Button>
        </div>
      </form>
    </Dialog>
  {/if}
{/if}

{#if choosingHost && current}
  <HostChoice workspace={current.id} pages={hostPages} beside={choosingHost === 'beside'} onChosen={hostChosen} onClose={() => (choosingHost = null)} />
{/if}

<style>
  .first {
    display: flex;
    flex-wrap: wrap;
    justify-content: center;
    gap: var(--space-2);
    margin-top: var(--space-2);
  }

  .empty-local {
    display: flex;
    justify-content: center;
    padding: var(--space-2);
  }

  .next {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-2);
    margin-bottom: var(--space-4);
    padding: var(--space-3);
    background: var(--bg-200);
    border-left: 4px solid var(--accent);
    border-radius: var(--radius-sm);
  }
  .next h2,
  .next p {
    margin: 0;
  }
  .next ul {
    margin: 0;
    padding-left: var(--space-4);
  }
  /* Pane widths are layout dimensions, kept here in one place. */
  .workspace {
    flex: 1;
    min-height: 0;
    display: grid;
    /* Side widths are the separators', never over 40 % and 35 % of the window. */
    grid-template-columns:
      var(--tree-col, min(calc(var(--tree-user, 320) * 1px), 40vw)) auto minmax(0, 1fr) auto
      var(--detail-col, min(calc(var(--detail-user, 352) * 1px), 35vw));
    grid-template-rows: minmax(0, 1fr);
  }

  /* A host page: the open hosts and its head over the whole width, its sections, and one content. */
  .hosting {
    grid-template-columns: 13rem minmax(0, 1fr);
    grid-template-rows: auto auto minmax(0, 1fr);
  }

  /* Two hosts side by side: each has its own head right above its content. */
  .hosting.side {
    grid-template-columns: 13rem minmax(0, 1fr) minmax(0, 1fr);
  }

  .hosting > :global(:not(.hp)),
  .page-body:not(.hp) {
    display: none;
  }

  .page-head {
    grid-column: 1 / -1;
    min-width: 0;
  }

  .page-title {
    grid-column: 1 / -1;
    grid-row: 2;
    min-width: 0;
  }

  .side > .page-title {
    grid-column: 2;
    display: grid;
  }

  .side > .page-title.right,
  .side.hosting > .page-body.right {
    grid-column: 3;
    border-left: 4px solid var(--border-200);
  }

  .page-nav {
    grid-column: 1;
    grid-row: 3;
  }

  .side > .page-nav {
    grid-row: 2 / 4;
  }

  .page-nav,
  .page-body {
    display: grid;
    min-width: 0;
    min-height: 0;
  }

  .hosting > .page-body,
  .hosting > .tabs {
    grid-column: 2;
    grid-row: 3;
  }

  .side.hosting > .tabs {
    grid-column: 2 / 4;
  }

  .tabs-area {
    display: contents;
  }

  .tabs-area[hidden] {
    display: none;
  }

  .section-head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2) var(--space-3);
    padding: var(--space-3) var(--space-6);
  }

  .section-head h2,
  .section-head p {
    margin: 0;
  }

  .section-head p {
    color: var(--ink-200);
  }

  @media (max-width: 56rem) {
    .hosting {
      grid-template-columns: minmax(0, 1fr);
      grid-template-rows: auto auto auto minmax(0, 1fr);
    }

    .hosting > .page-body,
    .hosting > .tabs {
      grid-column: 1;
      grid-row: 4;
    }
  }

  .pane {
    min-width: 0;
    overflow: auto;
    background: var(--bg-100);
    padding: var(--space-4);
  }

  .tree-closed {
    --tree-col: 0;
  }

  .detail-closed {
    --detail-col: 0;
  }

  /* A hidden pane stays as it is, out of sight and out of the tab order. */
  .tree-closed .tree,
  .detail-closed .detail {
    visibility: hidden;
    overflow: hidden;
    padding: 0;
    border: 0;
  }

  .tree {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .tree > :global(.finder) {
    min-height: 12rem;
  }

  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .actions > :global(.lr-menubutton) {
    flex: 1;
  }

  /* On a row of its own, so that Add and Tools keep their words. */
  .actions > :global(.lr-btn) {
    flex-basis: 100%;
  }

  .open-notice {
    align-self: stretch;
    display: flex;
    align-items: center;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-4);
    background: var(--bg-100);
    border-bottom: 1px solid var(--border-100);
  }

  .open-notice p {
    flex: 1;
    min-width: 0;
    margin: 0;
    overflow-wrap: anywhere;
  }

  .tree p {
    margin: 0;
  }

  .picker select {
    width: 100%;
  }

  .detail-name {
    margin: 0 0 var(--space-2);
    overflow-wrap: anywhere;
  }

  .tabs {
    display: flex;
    flex-direction: column;
    align-items: center;
    background: var(--bg-000);
  }

  .tabs[hidden] {
    display: none;
  }

  .fleet {
    padding: 0;
    background: var(--bg-000);
  }

  .tabs.open {
    align-items: stretch;
    padding: 0;
    overflow: hidden;
  }

  .pane-title {
    margin: 0 0 var(--space-3);
    color: var(--ink-200);
  }

  .empty {
    margin: 0;
    color: var(--ink-200);
  }

  .empty-state {
    /* Centred in the space under the bars, whatever the text. */
    box-sizing: border-box;
    max-width: 100%;
    margin: auto;
    padding: var(--space-6);
  }

  .dialog-form {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }
</style>
