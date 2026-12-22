<!--
  The workspace: a workspace picker and the organization tree on the left,
  the tab area in the middle (empty until terminals exist), and the
  selection's detail on the right. Controls a role cannot use are hidden;
  the server still decides every write.
-->
<script lang="ts">
  import { goto, pushState, replaceState } from '$app/navigation';
  import { onMount, tick } from 'svelte';
  import FolderInput from '@lucide/svelte/icons/folder-input';
  import FolderPlus from '@lucide/svelte/icons/folder-plus';
  import Pencil from '@lucide/svelte/icons/pencil';
  import Plus from '@lucide/svelte/icons/plus';
  import Trash from '@lucide/svelte/icons/trash-2';
  import Download from '@lucide/svelte/icons/download';
  import Upload from '@lucide/svelte/icons/upload';
  import Cable from '@lucide/svelte/icons/cable';
  import ListChecks from '@lucide/svelte/icons/list-checks';
  import SquareTerminal from '@lucide/svelte/icons/square-terminal';
  import ExportDialog from '../importexport/ExportDialog.svelte';
  import ImportDialog from '../importexport/ImportDialog.svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { getShell, toggleTheme } from '../shell';
  import {
    canEdit,
    createFolder,
    deleteFolder,
    getHost,
    getTelnetPolicy,
    fleetLimit,
    listHosts,
    subtreeHosts,
    deleteHost,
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
  import Detail from './Detail.svelte';
  import { inheritedChanges, sameChanges, type Moved, type MoveStep } from './move';
  import MoveDialog from './MoveDialog.svelte';
  import NewHostDialog from './NewHostDialog.svelte';
  import type { CreatedHost } from './api';
  import Palette from './Palette.svelte';
  import { openPanel } from './panel';
  import PanelDialog from './PanelDialog.svelte';
  import TelnetConfirm from './TelnetConfirm.svelte';
  import SerialConfirm from '../serial/SerialConfirm.svelte';
  import SerialPicker from '../serial/SerialPicker.svelte';
  import { getSerialPrefs, listPorts, tieState, type PickHost, type SerialChoice } from '../serial/serial';
  import type { Action } from './palette-search.svelte';
  import Tree from './Tree.svelte';
  import Activity from '@lucide/svelte/icons/activity';
  import type { FleetSource } from '../redfish/fleet';
  import Fleet from '../redfish/Fleet.svelte';
  import { RedfishStatus } from '../redfish/status.svelte';
  import { TerminalTabs, type Edge, type Pane, type PaneKind, type TerminalTarget } from '../terminal/tabs.svelte';
  import Terminals from '../terminal/Terminals.svelte';
  import OtherWindows from '../terminal/OtherWindows.svelte';
  import { canMove, DesktopWindows, MainWindows } from '../terminal/moves.svelte';
  import LayoutBar from '../terminal/LayoutBar.svelte';
  import { SavedLayouts } from '../terminal/saved-layouts.svelte';
  import type { Environment } from '../types';
  import ButtonBar from '../macros/ButtonBar.svelte';
  import { handOff } from '../macros/handoff';
  import { isSnippet, linesOf, shortcutOf, type Macro } from '../macros/macro';
  import Macros from '../macros/Macros.svelte';
  import SendDialog from '../macros/SendDialog.svelte';
  import TotpNotice from '../totp/Notice.svelte';
  import { MacroStore } from '../macros/store.svelte';
  import type { SendTargets } from '../macros/targets';
  import { sendLine } from '../terminal/multiexec';
  import { folderKey, hostKey, smartKey, smartRootKey, TreeModel, unfiledKey, type Row } from './tree-model.svelte';

  type Edit =
    | { mode: 'new-folder'; parent: string | null }
    | { mode: 'new-host'; parent: string | null }
    | { mode: 'rename'; row: Row }
    | { mode: 'delete'; row: Row };

  const api = getApi();
  const shell = getShell();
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
  /** The host just created with the New host dialog, for its next steps; cleared on dismiss. */
  let created = $state<CreatedHost | null>(null);
  let name = $state('');
  let editError = $state('');
  let busy = $state(false);

  /** A move in progress, and why the last one failed (shown next to the tree). */
  let moving = $state<{ row: Row; step: MoveStep } | null>(null);
  let moveBusy = $state(false);
  let moveError = $state('');
  let moveAlert = $state<HTMLParagraphElement>();

  // A refused move may come from a drop deep in a long tree; bring its message into view.
  $effect(() => {
    if (moveError) moveAlert?.scrollIntoView?.({ block: 'nearest' });
  });

  const editable = $derived(!!current && canEdit(current.role));
  /** Operators and admins hold connect; viewers see no terminal action. */
  const canConnect = $derived(!!current && canEdit(current.role));
  const renamable = $derived((selected?.kind === 'folder' && !selected.folder?.ancestorOnly) || selected?.kind === 'host');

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

  /** Terminal tabs: they outlive selections and workspace switches, not the page. */
  const tabs = new TerminalTabs();
  /**
   * Pop-out windows: browser windows on the web (T9.2b); on the desktop,
   * native windows that Go opens, since the desktop never calls
   * window.open (T9.2c). Panes that come back show at once.
   */
  const windows = desktop ? new DesktopWindows(tabs, api, () => (fleet = null)) : new MainWindows(tabs, () => (fleet = null));
  onMount(() => windows?.start());
  /** Saved layouts (T9.2d): restored panes wait disconnected for Connect. */
  const saved = new SavedLayouts(api, tabs, windows, desktop);
  const popOut = windows
    ? { kind: 'out' as const, can: (ids: number[]) => canMove(tabs, ids), run: (ids: number[]) => void windows.popOut(ids) }
    : undefined;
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
    selected?.kind === 'host' && ssh && ssh.hostId === selected.host?.id ? ssh.endpoints.filter((e) => e.kind !== 'ssh') : [],
  );

  interface PanelTarget {
    ws: string;
    hostId: string;
    hostName: string;
    environment: Environment | null;
    endpoint: Endpoint;
  }
  let panel = $state<{ target: PanelTarget; phase: 'confirm' | 'blocked' | 'error'; url?: string; error?: string } | null>(null);

  /** Opens a BMC panel; production asks first, and the confirming click opens it. */
  function requestPanel(h: { id: string; name: string }, environment: Environment | null, e: Endpoint) {
    if (!current || !canConnect) return;
    const target = { ws: current.id, hostId: h.id, hostName: h.name, environment, endpoint: e };
    if (environment === 'prod') panel = { target, phase: 'confirm' };
    else void launchPanel(target);
  }

  async function launchPanel(t: PanelTarget) {
    panel = null;
    const res = await openPanel(api, t.ws, t.hostId, t.endpoint.id, desktop);
    if (res.ok === 'blocked') panel = { target: t, phase: 'blocked', url: res.url };
    else if (!res.ok) panel = { target: t, phase: 'error', error: res.error };
  }
  const addr = (e: Endpoint) => (e.address.includes(':') ? `[${e.address}]:${e.port}` : `${e.address}:${e.port}`);

  function openTerminal(h: { id: string; name: string }, environment: Environment | null, e: Endpoint, kind: PaneKind = 'terminal') {
    if (!current || !canConnect) return;
    // A new pane must show with its environment: the fleet view gives way.
    fleet = null;
    tabs.open({ workspace: current.id, hostId: h.id, hostName: h.name, environment, endpointId: e.id, endpoint: addr(e) }, kind);
  }

  /** The open workspace's Telnet policy (T9.7); null while unknown. */
  let telnetPolicy = $state<TelnetMode | null>(null);
  /** The selected host's Telnet targets, from its detail panel. */
  let telnet = $state<{ hostId: string; targets: TelnetTarget[] } | null>(null);
  const selectedTelnet = $derived(
    selected?.kind === 'host' && telnet && telnet.hostId === selected.host?.id && telnetPolicy === 'on' ? telnet.targets : [],
  );
  /** A Telnet pane waiting for the prod confirmation (T9.7 Decision 7). */
  let telnetConfirm = $state<{ target: TerminalTarget; run: () => void } | null>(null);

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
      fleet = null;
      tabs.open(target, 'telnet');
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
      return { hosts: [...out.values()].sort((a, b) => a.name.localeCompare(b.name)), complete };
    } catch {
      return { hosts: [], complete: false };
    }
  }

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
    fleet = null;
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
    if (!tabs.split(at, edge, { workspace: ws.id, hostId: h.id, hostName: name, environment, endpointId: e.id, endpoint: addr(e) }))
      tabs.notice = 'A tab holds at most 4 panes.';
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
    if (p.kind === 'serial') return;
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
        if (tabs.pane(p.id) && !tabs.split(p.id, edge, target, 'telnet')) tabs.notice = 'A tab holds at most 4 panes.';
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

  /** A terminal refused for its host key: select the host and focus that key. */
  async function showHostKey(t: Pane) {
    const ws = workspaces.find((w) => w.id === t.workspace);
    if (!ws) return;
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
    focusEndpoint = t.endpointId;
  }

  /**
   * Tab shortcuts, which browsers let a page use: Alt+Shift+T opens a
   * terminal on the selected host, Alt+Shift+W closes the focused pane (the
   * tab with its last pane), Alt+Shift+Right and Left switch tabs, and
   * Alt+Shift+Up leaves the terminal for its tab (Tab goes to the shell
   * there). Alt+Shift+= splits the focused pane right and Alt+Shift+- down;
   * Alt+Shift+] and [ move the focus to the next and previous pane.
   */
  const shortcutKeys = ['KeyT', 'KeyW', 'ArrowRight', 'ArrowLeft', 'ArrowUp', 'Equal', 'Minus', 'BracketRight', 'BracketLeft'];
  const isTabShortcut = (e: KeyboardEvent) =>
    e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && shortcutKeys.includes(e.code);
  /** A macro shortcut the user bound (T9.5); any other Ctrl+Alt key goes to the terminal. */
  const macroOfKey = (e: KeyboardEvent): Macro | undefined => {
    const key = shortcutOf(e);
    return key && macros?.phase === 'ready' ? macros.byShortcut(key) : undefined;
  };
  const isShortcut = (e: KeyboardEvent) => isTabShortcut(e) || !!macroOfKey(e);

  const focusedPane = $derived(tabs.pane(tabs.tab(tabs.active)?.focused ?? -1));

  function tabKey(event: KeyboardEvent) {
    event.preventDefault();
    if (event.code === 'KeyT') terminalFromSelection();
    // The panes are hidden under the fleet view: nothing acts on them unseen.
    else if (fleet) return;
    else if (event.code === 'KeyW' && focusedPane) tabs.closePane(focusedPane.id);
    else if ((event.code === 'Equal' || event.code === 'Minus') && focusedPane)
      void splitPane(focusedPane, event.code === 'Equal' ? 'right' : 'bottom');
    else if (event.code === 'BracketRight') tabs.focusNext(1);
    else if (event.code === 'BracketLeft') tabs.focusNext(-1);
    else if (event.code === 'ArrowRight') tabs.move(1);
    else if (event.code === 'ArrowLeft') tabs.move(-1);
    else if (event.code === 'ArrowUp' && tabs.active !== null)
      document.querySelector<HTMLElement>(`[data-tab="${tabs.active}"]`)?.focus();
  }

  /** Selects a row, as the user did, and records it in the history. */
  function choose(row: Row | null) {
    focusEndpoint = null;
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

  // Back and forward: a new workspace opens; otherwise the selection follows the URL.
  onMount(() => {
    const onPop = () => {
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
    current = ws;
    selectGen++;
    selected = null;
    treeError = '';
    edit = null;
    moving = null;
    transfer = null;
    moveError = '';
    paletteOpen = false;
    fleet = null;
    telnetPolicy = null;
    telnet = null;
    void getTelnetPolicy(api, ws.id).then((res) => {
      if (current?.id === ws.id) telnetPolicy = res.ok ? res.data : null;
    });
    saved.skipPending();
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
    macros = new MacroStore(api, ws.id);
    void macros.load();
    const m = new TreeModel(api, ws.id);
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
    return [...seen].map(([id, name]) => ({ id, name })).sort((a, b) => a.name.localeCompare(b.name));
  });

  async function refresh(m: TreeModel) {
    const err = await m.reload();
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
    const [item, target] = await Promise.all([
      resolvedSettings(api, ws, moved),
      dest ? resolvedSettings(api, ws, { folder: dest }) : Promise.resolve(null),
    ]);
    moveBusy = false;
    if (model !== m) return;
    const failed = !item.ok ? item : target && !target.ok ? target : null;
    if (failed) {
      moving = { row: r, step: { phase: 'preview', dest, changes: [], error: errorText(failed) } };
      return;
    }
    if (!item.ok) return;
    const changes = inheritedChanges(moved, item.data, target?.ok ? target.data : null, (id) => m.hostName(id));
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
    const [item, target] = await Promise.all([
      resolvedSettings(api, ws, moved),
      dest ? resolvedSettings(api, ws, { folder: dest }) : Promise.resolve(null),
    ]);
    moveBusy = false;
    if (model !== m || moving?.row !== r) return;
    const failed = !item.ok ? item : target && !target.ok ? target : null;
    if (failed || !item.ok) {
      moving = { row: r, step: { phase: 'preview', dest, changes: [], error: failed ? errorText(failed) : '' } };
      return;
    }
    const changes = inheritedChanges(moved, item.data, target?.ok ? target.data : null, (id) => m.hostName(id));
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

  /** The open workspace's macros (T9.5), the Macros panel, and the macro being sent. */
  let macros = $state<MacroStore | null>(null);
  let macroPanel = $state(false);
  let sendingMacro = $state<Macro | null>(null);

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
          hostName: p.hostName,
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
            joined: joined.length,
            hasProd: joined.some((id) => tabs.pane(id)?.environment === 'prod'),
            send: (line, macro, confirmDestructive) => sendLine(api, groupWs, { group: groupId, line, secret: false, confirmDestructive, macro }),
          }
        : null;
    const name = sendingMacro?.name ?? '';
    const run: SendTargets['run'] = ws && canRunFleet ? (command, ref) => runCommand(selected, { command, ref, name }) : null;
    return { pane, group, run, openTerminals: tabs.panes.length };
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
  let transfer = $state<'export' | 'import' | null>(null);

  /** Ctrl+K or Cmd+K opens the palette, unless another dialog is open. */
  function globalKey(event: KeyboardEvent) {
    const m = macroOfKey(event);
    if (m) {
      event.preventDefault();
      if (!edit && !moving && !paletteOpen && !transfer && !macroPanel && !sendingMacro) useMacro(m);
      return;
    }
    if (isTabShortcut(event)) {
      if (!edit && !moving && !paletteOpen && !transfer && !telnetConfirm && !serialPicker && !serialConfirm) tabKey(event);
      return;
    }
    if (!(event.ctrlKey || event.metaKey) || event.altKey || event.shiftKey || event.key.toLowerCase() !== 'k') return;
    if (!model || edit || moving || transfer || macroPanel || sendingMacro || telnetConfirm || serialPicker || serialConfirm) return;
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
      for (const e of selectedSsh) {
        const label = selectedSsh.length === 1 ? `Open terminal on ${h.name}` : `Open terminal on ${h.name} (${addr(e)})`;
        out.push({ id: `terminal:${e.id}`, label, run: () => openTerminal(h, env, e) });
        const files = selectedSsh.length === 1 ? `Open files on ${h.name}` : `Open files on ${h.name} (${addr(e)})`;
        out.push({ id: `files:${e.id}`, label: files, run: () => openTerminal(h, env, e, 'sftp') });
      }
      // Telnet (T9.7): every label says it is unencrypted; prod asks first.
      for (const t of envKnown ? selectedTelnet : []) {
        out.push({ id: `telnet:${t.id}`, label: `Open Telnet (unencrypted) to ${telnetAddr(t)} on ${h.name}`, run: () => openTelnet(h, env, t) });
      }
      for (const e of selectedPanels) {
        const label = selectedPanels.length === 1 ? `Open BMC panel of ${h.name}` : `Open BMC panel of ${h.name} (${addr(e)})`;
        out.push({ id: `panel:${e.id}`, label, run: () => requestPanel(h, env, e) });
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
            label,
            run: () => {
              fleet = null;
              void tabs.split(at.id, 'right', target);
            },
          });
        }
      }
    }
    if (desktop && canConnect) out.push({ id: 'serial', label: 'Open serial console…', run: () => (serialPicker = true) });
    if (editable) {
      out.push({ id: 'new-host', label: 'New host', run: () => begin({ mode: 'new-host', parent: parentOfSelection() }) });
      out.push({ id: 'new-folder', label: 'New folder', run: () => begin({ mode: 'new-folder', parent: parentOfSelection() }) });
      const r = selected;
      if (r && renamable) out.push({ id: 'move', label: `Move ${kindWord(r)} ${r.label} to…`, run: () => startMove(r) });
    }
    const src = selectedFleet;
    if (src) out.push({ id: 'fleet', label: `Show fleet status of ${src.kind === 'unfiled' ? 'Unfiled' : src.name}`, run: () => (fleet = src) });
    const ws = current;
    if (ws) out.push({ id: 'credentials', label: 'Open credential profiles', run: () => goto(`/credentials?${new URLSearchParams({ w: ws.id })}`) });
    if (ws) out.push({ id: 'export', label: `Export workspace ${ws.name}…`, run: () => (transfer = 'export') });
    if (ws && editable) out.push({ id: 'import', label: `Import hosts into ${ws.name}…`, run: () => (transfer = 'import') });
    if (ws && editable) out.push({ id: 'discovery', label: 'Discover devices', run: () => goto(`/discovery?${new URLSearchParams({ w: ws.id })}`) });
    if (ws && canRunFleet) {
      const r = selected;
      const on = r && (r.kind === 'host' || r.kind === 'folder' || r.kind === 'smart') ? ` on ${r.label}` : '';
      out.push({ id: 'run-command', label: `Run command${on}…`, run: () => runCommand(r) });
      out.push({ id: 'runbooks', label: 'Open runbooks', run: openRunbooks });
      // MultiExec (T9.4): the picker starts with the focused pane chosen.
      if (tabs.panes.some((p) => p.kind === 'terminal')) {
        const at = focusedPane;
        out.push({ id: 'broadcast', label: 'Broadcast to terminals…', run: () => tabs.broadcast.pick(at?.kind === 'terminal' ? [at.id] : []) });
      }
    }
    if (ws && macros?.phase === 'ready') {
      out.push({ id: 'macros', label: 'Macros…', run: () => (macroPanel = true) });
      for (const m of macros.macros) out.push({ id: `macro:${m.id}`, label: `Send macro ${m.name}…`, run: () => (sendingMacro = m) });
    }
    out.push({ id: 'theme', label: 'Toggle light and dark theme', run: () => toggleTheme() });
    if (shell) out.push({ id: 'logout', label: desktop ? 'Lock (seal the vault)' : 'Log out', run: shell.logout });
    for (const w of workspaces) {
      if (w.id !== current?.id) out.push({ id: `ws:${w.id}`, label: `Switch to workspace ${w.name} (${roleLabel(w)})`, run: () => void open(w) });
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
  async function selectInTree(m: TreeModel, key: string, fallback?: Row) {
    const row = m.rows.find((r) => r.key === key) ?? fallback;
    if (!row) return;
    choose(row);
    await tick();
    focusRow(key);
  }

  /** A palette host: open its folder (or Unfiled) and select it there. */
  async function goToHost(h: Host) {
    if (!model) return;
    const m = model;
    const gen = ++selectGen;
    reveal(m, h.folderId);
    const group = h.folderId ? folderKey(h.folderId) : unfiledKey;
    await m.showHosts(group);
    if (model !== m || gen !== selectGen) return;
    // A host beyond the folder's first page is not in the tree; its detail still opens.
    const row: Row = { key: hostKey(group, h.id), kind: 'host', label: h.name, level: 1, posinset: 1, setsize: 1, parentKey: group, expandable: false, expanded: false, host: h, group };
    await selectInTree(m, row.key, row);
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

<!-- A drag that ends anywhere ends the host drag, even if the tree row is gone. -->
<svelte:window onkeydown={globalKey} ondragend={() => (dragHost = null)} ondrop={() => (dragHost = null)} />

<main class="workspace">
  <nav class="pane tree" aria-label="Organization">
    {#if phase === 'loading'}
      <p class="empty small" role="status">Loading workspaces…</p>
    {:else if phase === 'failed'}
      <p class="lr-field__error" role="alert">{loadError}</p>
      <Button onclick={start}>Try again</Button>
    {:else if workspaces.length === 0}
      <h2 class="pane-title label">Organization</h2>
      <p class="empty small">You are not a member of any workspace yet. Ask an instance admin to add you to one.</p>
    {:else}
      <div class="lr-field picker">
        <label class="lr-field__label" for="workspace-picker">Workspace</label>
        <select id="workspace-picker" class="lr-input" value={current?.id} onchange={pick}>
          {#each workspaces as w (w.id)}
            <option value={w.id}>{w.name} ({roleLabel(w)})</option>
          {/each}
        </select>
        {#if current?.limited}
          <p class="small muted">Limited access: you see only the folders an admin gave you.</p>
        {/if}
      </div>

      <TotpNotice workspace={current?.id} />

      <div class="toolbar" role="toolbar" aria-label="Inventory actions">
        <Button variant="ghost" onclick={() => (transfer = 'export')}>{#snippet icon()}<Download />{/snippet}Export</Button>
        {#if editable}
          <Button variant="ghost" disabled={!model} onclick={() => (transfer = 'import')}>{#snippet icon()}<Upload />{/snippet}Import</Button>
        {/if}
        {#if desktop && canConnect}
          <Button variant="ghost" onclick={() => (serialPicker = true)}>{#snippet icon()}<Cable />{/snippet}Serial console…</Button>
        {/if}
        {#if canRunFleet}
          <Button variant="ghost" onclick={() => runCommand()}>{#snippet icon()}<SquareTerminal />{/snippet}Run command</Button>
          <Button variant="ghost" onclick={openRunbooks}>{#snippet icon()}<ListChecks />{/snippet}Runbooks</Button>
        {/if}
      </div>

      {#if editable}
        <div class="toolbar" role="toolbar" aria-label="Tree actions">
          <Button
            variant="ghost"
            aria-label="New folder"
            title="New folder"
            onclick={() => begin({ mode: 'new-folder', parent: parentOfSelection() })}
          >
            {#snippet icon()}<FolderPlus />{/snippet}
          </Button>
          <Button
            variant="ghost"
            aria-label="New host"
            title="New host"
            onclick={() => begin({ mode: 'new-host', parent: parentOfSelection() })}
          >
            {#snippet icon()}<Plus />{/snippet}
          </Button>
          <Button
            variant="ghost"
            aria-label="Rename"
            disabled={!renamable}
            disabledReason="Select a folder or host to rename."
            onclick={() => selected && renameRow(selected)}
          >
            {#snippet icon()}<Pencil />{/snippet}
          </Button>
          <Button
            variant="ghost"
            aria-label="Delete"
            disabled={!renamable}
            disabledReason="Select a folder or host to delete."
            onclick={() => selected && deleteRow(selected)}
          >
            {#snippet icon()}<Trash />{/snippet}
          </Button>
          <Button
            variant="ghost"
            aria-label="Move to…"
            aria-keyshortcuts="Control+Shift+M"
            disabled={!renamable || moveBusy}
            disabledReason="Select a folder or host to move."
            onclick={() => selected && startMove(selected)}
          >
            {#snippet icon()}<FolderInput />{/snippet}
          </Button>
        </div>
      {/if}

      {#if treeError}
        <p class="lr-field__error" role="alert">{treeError}</p>
        {#if !model && current}
          {@const ws = current}
          <Button onclick={() => open(ws)}>Try again</Button>
        {/if}
      {/if}

      {#if moveError}
        <p bind:this={moveAlert} class="lr-field__error" role="alert">{moveError}</p>
      {:else if moveBusy && !moving}
        <p class="empty small" role="status">Checking what the move changes…</p>
      {/if}

      {#if !model && !treeError}
        <p class="empty small" role="status">Loading folders…</p>
      {:else if model}
        <Tree
          {model}
          selected={selected?.key ?? null}
          onSelect={choose}
          onRename={editable ? renameRow : undefined}
          onDelete={editable ? deleteRow : undefined}
          onMove={editable ? startMove : undefined}
          onDrop={editable ? dropMove : undefined}
          onDragHost={canConnect ? (h) => (dragHost = h && tabs.tabs.length > 0 ? h : null) : undefined}
          status={redfish ? (id) => redfish!.byHost(id) : undefined}
        />
      {/if}
    {/if}
  </nav>

  {#if fleet && current}
    {@const src = fleet}
    <section class="pane fleet" aria-label="Fleet status">
      {#key `${current.id}:${src.kind}:${src.kind === 'unfiled' ? '' : src.id}`}
        <Fleet
          workspace={current.id}
          source={src}
          status={redfish}
          currentHost={selected?.kind === 'host' ? (selected.host?.id ?? null) : null}
          onSelect={(h) => void goToHost(h)}
          onBack={backToTabs}
        />
      {/key}
    </section>
  {/if}
  <!-- Hidden, not destroyed, while the fleet table shows: open terminals stay connected. -->
  <section class="pane tabs" class:open={tabs.tabs.length > 0} aria-label="Tabs" hidden={!!fleet}>
    {#if windows}<OtherWindows {windows} />{/if}
    {#if current}<LayoutBar layouts={saved} workspace={current.id} {tabs} {canConnect} />{/if}
    {#if tabs.tabs.length > 0}
      {#if macros?.phase === 'ready' && canConnect}
        {@const store = macros}
        <ButtonBar {store} onUse={useMacro} onPanel={() => (macroPanel = true)} />
      {/if}
      <Terminals
        {tabs}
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
      />
    {:else}
      <div class="empty-state">
        {#if tabs.notice}<p class="body" role="status">{tabs.notice}</p>{/if}
        <h1 class="heading-2">No host open</h1>
        <p class="body">Select a host in the tree to see its details{canConnect ? ' and open a terminal' : ''}.</p>
      </div>
    {/if}
  </section>

  <aside class="pane detail" aria-label="Detail">
    {#if (selected?.kind === 'host' || selected?.kind === 'folder') && model && current}
      {@const m = model}
      {#if created && selected.host?.id === created.id}
        {@const c = created}
        <section class="next" aria-label="Next steps for {c.name}">
          <h2 class="label">Next steps for {c.name}</h2>
          <ul class="small">
            {#if c.endpoints.length === 0}
              <li>Add an endpoint below to reach the host.</li>
            {/if}
            {#if c.endpoints.some((e) => e.kind === 'ssh')}
              <li>An admin confirms each SSH endpoint's host key below before anyone connects.</li>
              <li>Then open a terminal from the SSH endpoint.</li>
            {/if}
            {#if c.endpoints.some((e) => e.kind !== 'ssh')}
              <li>An admin confirms each BMC or HTTPS certificate below before any credential is sent.</li>
            {/if}
          </ul>
          <Button variant="ghost" onclick={() => (created = null)}>Dismiss</Button>
        </section>
      {/if}
      {#key `${current.id}:${selected.key}`}
        <Detail
          model={m}
          workspace={current}
          row={selected}
          onRename={renameRow}
          onChanged={() => refresh(m)}
          onOpenTerminal={canConnect && selected.host ? (e, env) => openTerminal(selected!.host!, env, e) : undefined}
          onOpenFiles={canConnect && selected.host ? (e, env) => openTerminal(selected!.host!, env, e, 'sftp') : undefined}
          onOpenPanel={canConnect && selected.host ? (e, env) => requestPanel(selected!.host!, env, e) : undefined}
          onEndpoints={(hostId, endpoints, environment) => (ssh = { hostId, endpoints, environment })}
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
        <Button onclick={() => (fleet = src)}>{#snippet icon()}<Activity />{/snippet}Fleet status</Button>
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
    onHost={(h) => fromPalette(() => goToHost(h))}
    onFolder={(f) => fromPalette(() => goToFolder(f))}
    onSmart={(s) => fromPalette(() => goToSmart(s))}
    onClose={() => (paletteOpen = false)}
  />
{/if}

{#if macroPanel && macros}
  <Macros
    store={macros}
    canPersonal={canConnect}
    canShared={current?.role === 'admin'}
    onSend={(m) => {
      macroPanel = false;
      sendingMacro = m;
    }}
    onClose={() => (macroPanel = false)}
  />
{/if}

{#if sendingMacro && macros}
  {#key sendingMacro.id}
    <SendDialog store={macros} macro={sendingMacro} targets={sendTargets} onClose={() => (sendingMacro = null)} />
  {/key}
{/if}

{#if panel}
  {@const p = panel}
  <PanelDialog
    hostName={p.target.hostName}
    address={addr(p.target.endpoint)}
    environment={p.target.environment}
    phase={p.phase}
    url={p.url}
    error={p.error}
    onConfirm={() => void launchPanel(p.target)}
    onClose={() => (panel = null)}
  />
{/if}

{#if telnetConfirm}
  {@const c = telnetConfirm}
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
    onClose={() => (telnetConfirm = null)}
  />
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

{#if transfer === 'export' && current}
  <ExportDialog workspace={current} onClose={() => (transfer = null)} />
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

<style>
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
  .next h2 {
    margin: 0;
  }
  .next ul {
    margin: 0;
    padding-left: var(--space-4);
  }
  /* Pane widths are layout dimensions, kept here in one place. */
  .workspace {
    --tree-width: minmax(14rem, 18rem);
    --detail-width: minmax(16rem, 22rem);

    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-columns: var(--tree-width) 1fr var(--detail-width);
  }

  .pane {
    min-width: 0;
    overflow: auto;
    background: var(--bg-100);
    padding: var(--space-4);
  }

  .tree {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    border-right: 1px solid var(--border-100);
  }

  .tree p {
    margin: 0;
  }

  .picker select {
    width: 100%;
  }

  .toolbar {
    display: flex;
    gap: var(--space-1);
  }

  .detail {
    border-left: 1px solid var(--border-100);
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
    /* Centred in the space under the bars. */
    margin: auto;
    text-align: center;
    padding: var(--space-12);
  }

  .empty-state h1 {
    margin: 0 0 var(--space-2);
  }

  .empty-state p {
    margin: 0;
    color: var(--ink-200);
  }

  .dialog-form {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }
</style>
