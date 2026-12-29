// The open terminal and files tabs of the page and the panes they are split into.
// They live in the workspace screen's memory only: a reload ends them (no
// reconnect across reloads in v1.0), and nothing about them is stored.
//
// Panes are kept in one flat list in the order they opened, and the page
// renders them from that list, so splitting, closing a neighbour or moving
// a pane into another tab never remounts a terminal (and never reconnects
// it). Each tab's layout only says where its panes go.
import { SvelteMap } from 'svelte/reactivity';
import { gridLayout } from './grid';
import { MacroRecorder } from '../macros/recorder.svelte';
import type { LocalPane } from '../local/local';
import type { SerialPane } from '../serial/serial';
import type { Environment } from '../types';
import { Broadcast } from './multiexec.svelte';
import type { TerminalSession } from './session.svelte';

export type InsertResult = 'sent' | 'closed' | 'not_bracketed';

/** How a terminal pane takes a macro's final text (T9.5): typed as a paste, then Enter if run. */
export interface Inserter {
  /** The remote turned bracketed paste on, so a multi-line paste waits for Enter. */
  bracketedPaste(): boolean;
  /**
   * 'closed' when the terminal is not connected; 'not_bracketed' for
   * several lines while bracketed paste is off, unless the user confirmed
   * that each line runs (checked at insert time, not when the dialog opened).
   */
  insert(text: string, run: boolean, linesConfirmed?: boolean): InsertResult;
}

export interface TerminalTarget {
  workspace: string;
  hostId: string;
  hostName: string;
  /** The host's resolved environment when the pane opened. */
  environment: Environment | null;
  /** The SSH endpoint's ID, or for a Telnet pane the Telnet target's ID (T9.7). */
  endpointId: string;
  /** address:port, to tell two SSH endpoints (or Telnet targets) of one host apart. */
  endpoint: string;
}

/**
 * What a pane shows: an SSH terminal, the host's files over SFTP, or a
 * Telnet terminal (T9.7). A Telnet pane is a terminal on screen, but its
 * socket has no window moves, MultiExec or host statistics. A serial pane
 * (T10.5b2) is the same on a local port: hostId is the tied host or '', and
 * endpointId is the port's ID (valid only until the ports are listed again).
 * An empty pane (R0.10) waits for a host and holds nothing to save.
 * A local pane (R0.11, desktop only) is a shell of this computer: no host,
 * and endpointId is the shell's ID. Like serial, its socket has no window
 * moves, server-side MultiExec or host statistics.
 * A VNC pane (R0.11) shows a screen: endpointId is the VNC endpoint's ID,
 * and it has no terminal, so none of MultiExec, moves or statistics apply.
 * An RDP pane (R0.19D) is the same for a Remote Desktop inside Lumarack.
 * A tools pane (R0.15) is the host's server tools over SSH; it has no terminal
 * either, and saved layouts and the last session leave it out.
 */
export type PaneKind = 'terminal' | 'sftp' | 'telnet' | 'serial' | 'local' | 'vnc' | 'rdp' | 'tools' | 'empty';

export interface Pane extends TerminalTarget {
  id: number;
  kind: PaneKind;
  /** Raised by Reconnect, which opens a new terminal in the pane. */
  generation: number;
  /** Shown with a Connect button and no terminal until the user connects (T9.2b). */
  disconnected: boolean;
  /** Opened from a saved layout (T9.2d) or the last session (R0.10), so its placeholder says so. */
  restored?: 'layout' | 'session';
  /** A serial pane's port and line settings. */
  serial?: SerialPane;
  /** A local pane's shell. */
  local?: LocalPane;
  /** The directory a files pane lists first ("Open Files here"); home without it. */
  startPath?: string;
}

/** A pane of a restored tab: where it connects, and a serial pane's port or a local pane's shell. */
export type RestoreTarget = TerminalTarget & { kind: PaneKind; serial?: SerialPane; local?: LocalPane };

/** How a pane opens: on a new terminal, attached to a detached one, or not at all. */
export interface OpenAs {
  /** A reattach ticket (T9.2a), used once by the pane's first terminal. */
  ticket?: string;
  disconnected?: boolean;
  /** A serial pane's data (kind 'serial'). */
  serial?: SerialPane;
  /** A local pane's shell (kind 'local'). */
  local?: LocalPane;
  /** A files pane's first directory. */
  startPath?: string;
}

/** A leaf, or two parts side by side ('row') or one above the other ('column'). */
export type Tree<T> = { pane: T } | { dir: 'row' | 'column'; ratio: number; a: Tree<T>; b: Tree<T> };
/** A tab's panes by ID. */
export type Layout = Tree<number>;

export interface TerminalTab {
  id: number;
  layout: Layout;
  /** The pane that takes keys, shortcuts and splits. */
  focused: number;
  /** The user's own name for the tab (R0.12): shown beside the host names, kept in this window only. */
  label?: string;
}

export const maxTabLabel = 64;

export type Edge = 'left' | 'right' | 'top' | 'bottom';

/** A box in fractions of the tab's area. */
export interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}

/** A split's divider: its path from the root ('a'/'b' steps), direction, box and ratio. */
export interface Divider {
  path: string;
  dir: 'row' | 'column';
  box: Box;
  ratio: number;
}

export const maxPanes = 8;
/** Most tabs that moving panes out makes: what the last session and saved layouts keep. */
export const maxTabs = 32;
export const minRatio = 0.2;
export const maxRatio = 0.8;

const emptyTarget = (): TerminalTarget => ({ workspace: '', hostId: '', hostName: '', environment: null, endpointId: '', endpoint: '' });

/** What a grid pane holds: an open pane moved there, a new one, or nothing. */
export type GridItem = { pane: number } | { target: TerminalTarget; kind: PaneKind } | null;

const isPane = (l: Layout): l is { pane: number } => 'pane' in l;

/** The tab's pane IDs, left to right and top to bottom. */
export function paneIds(l: Layout): number[] {
  return isPane(l) ? [l.pane] : [...paneIds(l.a), ...paneIds(l.b)];
}

/** Where each pane goes and where each divider is. */
export function place(l: Layout, box: Box = { x: 0, y: 0, w: 1, h: 1 }, path = '') {
  const panes = new Map<number, Box>();
  const dividers: Divider[] = [];
  const walk = (n: Layout, b: Box, p: string) => {
    if (isPane(n)) {
      panes.set(n.pane, b);
      return;
    }
    dividers.push({ path: p, dir: n.dir, box: b, ratio: n.ratio });
    const [first, second]: [Box, Box] =
      n.dir === 'row'
        ? [{ ...b, w: b.w * n.ratio }, { ...b, x: b.x + b.w * n.ratio, w: b.w * (1 - n.ratio) }]
        : [{ ...b, h: b.h * n.ratio }, { ...b, y: b.y + b.h * n.ratio, h: b.h * (1 - n.ratio) }];
    walk(n.a, first, p + 'a');
    walk(n.b, second, p + 'b');
  };
  walk(l, box, path);
  return { panes, dividers };
}

/** l with the pane leaf replaced by what f returns (null removes it). */
function replace(l: Layout, pane: number, f: (leaf: Layout) => Layout | null): Layout | null {
  if (isPane(l)) return l.pane === pane ? f(l) : l;
  const a = replace(l.a, pane, f);
  const b = replace(l.b, pane, f);
  if (!a) return b;
  if (!b) return a;
  return { dir: l.dir, ratio: l.ratio, a, b };
}

const clampRatio = (r: number) => Math.min(Math.max(r, minRatio), maxRatio);

export class TerminalTabs {
  panes = $state<Pane[]>([]);
  tabs = $state<TerminalTab[]>([]);
  active = $state<number | null>(null);
  /** Counts requests to put the keyboard in the front tab's focused pane. */
  focusAsks = $state(0);
  /** Why a dropped host did not open, shown above the panes until the next drop. */
  notice = $state('');
  /** Each terminal pane's session, for the statistics bar (T9.1) and moves (T9.2b). */
  readonly sessions = new SvelteMap<number, TerminalSession>();
  /** The directory each terminal pane's shell last reported (OSC 7, R0.12). */
  readonly dirs = new SvelteMap<number, string>();
  /** Each connected terminal pane's way to take a macro's text (T9.5). */
  readonly inserters = new SvelteMap<number, Inserter>();
  /** The pane filling the app window (R0.10), or null. */
  maximized = $state<number | null>(null);
  /** Records a macro from one terminal of this window (R0.10, T102); memory only. */
  readonly recorder = new MacroRecorder();
  /** The window's MultiExec group (T9.4). */
  readonly broadcast = new Broadcast(this.sessions, (id) => this.pane(id));
  /** Reattach tickets by pane, taken once; never in state. */
  #tickets = new Map<number, string>();
  #next = 1;

  #pane(target: TerminalTarget, kind: PaneKind, as: OpenAs = {}): Pane {
    const id = this.#next++;
    if (as.ticket) this.#tickets.set(id, as.ticket);
    this.panes.push({ ...target, kind, id, generation: 0, disconnected: !as.ticket && !!as.disconnected, ...(as.serial ? { serial: as.serial } : {}), ...(as.local ? { local: as.local } : {}), ...(as.startPath ? { startPath: as.startPath } : {}) });
    // The state's own (proxied) object, which later changes go through.
    return this.panes[this.panes.length - 1];
  }

  /** A new tab with one pane on the target, in front. */
  open(target: TerminalTarget, kind: PaneKind = 'terminal', as: OpenAs = {}): TerminalTab {
    const pane = this.#pane(target, kind, as);
    this.tabs.push({ id: this.#next++, layout: { pane: pane.id }, focused: pane.id });
    const tab = this.tabs[this.tabs.length - 1];
    this.active = tab.id;
    return tab;
  }

  /**
   * A new tab of items in a grid of cols columns (R0.10). Open panes move
   * there, still connected (the flat pane list never remounts them); a tab
   * they leave empty closes.
   */
  openGrid(items: GridItem[], cols: number): TerminalTab | null {
    const ids: number[] = [];
    for (const item of items.slice(0, maxPanes)) {
      if (item && 'pane' in item) {
        if (!ids.includes(item.pane) && this.#detach(item.pane)) ids.push(item.pane);
      } else ids.push(this.#pane(item?.target ?? emptyTarget(), item?.kind ?? 'empty').id);
    }
    if (ids.length === 0) return null;
    this.tabs.push({ id: this.#next++, layout: gridLayout(ids, cols), focused: ids[0] });
    const tab = this.tabs[this.tabs.length - 1];
    this.active = tab.id;
    return tab;
  }

  /**
   * A new tab with another tab's layout (R0.12): one new pane for every
   * entry, none where it is null, and the split around it closes up. The
   * caller has made every check a normal open makes.
   */
  openCopy(layout: Layout, focused: number, items: ReadonlyMap<number, RestoreTarget | null>): TerminalTab | null {
    const made = new Map<number, number>();
    const build = (n: Layout): Layout | null => {
      if (isPane(n)) {
        const item = items.get(n.pane);
        if (!item) return null;
        const { kind, local, serial, ...target } = item;
        const pane = this.#pane(target, kind, { local, serial });
        made.set(n.pane, pane.id);
        return { pane: pane.id };
      }
      const a = build(n.a);
      const b = build(n.b);
      if (!a || !b) return a ?? b;
      return { dir: n.dir, ratio: n.ratio, a, b };
    };
    const copy = build(layout);
    if (!copy) return null;
    this.tabs.push({ id: this.#next++, layout: copy, focused: made.get(focused) ?? paneIds(copy)[0] });
    const tab = this.tabs[this.tabs.length - 1];
    this.active = tab.id;
    return tab;
  }

  /** Names a tab, or with '' takes its name away. */
  rename(id: number, label: string) {
    const tab = this.tab(id);
    if (tab) tab.label = label.trim().slice(0, maxTabLabel) || undefined;
  }

  /** Closes every tab but this one, among those on show. */
  closeOthers(id: number, among: TerminalTab[] = this.tabs) {
    for (const other of among.map((t) => t.id)) if (other !== id) this.close(other);
    if (this.tab(id)) this.active = id;
  }

  /** Takes a pane out of its tab's layout, keeping the pane. */
  #detach(pane: number): boolean {
    const tab = this.tabOf(pane);
    if (!tab) return false;
    const rest = replace(tab.layout, pane, () => null);
    if (!rest) this.tabs.splice(this.tabs.indexOf(tab), 1);
    else {
      tab.layout = rest;
      if (tab.focused === pane) tab.focused = paneIds(rest)[0];
    }
    return true;
  }

  /** Whether the pane's tab holds more than this pane. */
  isSplit(pane: number): boolean {
    const tab = this.tabOf(pane);
    return !!tab && !isPane(tab.layout);
  }

  /** Why "Move to own tab" cannot run for the pane, or ''. */
  moveOutBlocked(pane: number): string {
    if (!this.isSplit(pane)) return 'The pane is already alone in its tab.';
    if (this.maximized !== null) return 'Exit full screen first.';
    return this.tabs.length >= maxTabs ? `At most ${maxTabs} tabs: close one first.` : '';
  }

  /** Why "Unsplit all" cannot run for the tab, or ''. */
  unsplitBlocked(id: number): string {
    const tab = this.tab(id);
    if (!tab || isPane(tab.layout)) return 'The tab is not split.';
    if (this.maximized !== null) return 'Exit full screen first.';
    return this.tabs.length + paneIds(tab.layout).length - 1 > maxTabs ? `At most ${maxTabs} tabs: close some first.` : '';
  }

  /**
   * Gives a pane of a split tab its own tab, next to that one and in front.
   * The pane stays in the flat list, so it stays connected with its screen.
   */
  movePaneOut(pane: number): boolean {
    const tab = this.tabOf(pane);
    this.notice = this.moveOutBlocked(pane);
    if (!tab || this.notice) return false;
    const order = paneIds(tab.layout);
    const focused = tab.focused;
    this.#detach(pane);
    if (focused === pane) {
      const left = paneIds(tab.layout);
      tab.focused = left[Math.min(order.indexOf(pane), left.length - 1)];
    }
    const id = this.#next++;
    this.tabs.splice(this.tabs.indexOf(tab) + 1, 0, { id, layout: { pane }, focused: pane });
    this.active = id;
    this.focusAsks++;
    return true;
  }

  /**
   * Every pane of a split tab becomes its own tab, in layout order: the first
   * keeps the tab (and its name), the others follow it. All stay connected.
   */
  unsplit(id: number): boolean {
    const tab = this.tab(id);
    this.notice = this.unsplitBlocked(id);
    if (!tab || this.notice) return false;
    const [first, ...rest] = paneIds(tab.layout);
    const focused = tab.focused;
    const made = rest.map((pane) => ({ id: this.#next++, layout: { pane }, focused: pane }));
    tab.layout = { pane: first };
    tab.focused = first;
    this.tabs.splice(this.tabs.indexOf(tab) + 1, 0, ...made);
    if (this.active === id) {
      this.active = made.find((t) => t.focused === focused)?.id ?? id;
      this.focusAsks++;
    }
    return true;
  }

  /** Puts a host (or a local shell) in an empty pane, at the same place. */
  fill(id: number, target: TerminalTarget, kind: PaneKind = 'terminal', as: OpenAs = {}): Pane | null {
    const tab = this.tabOf(id);
    if (!tab || this.pane(id)?.kind !== 'empty') return null;
    const pane = this.#pane(target, kind, as);
    tab.layout = replace(tab.layout, id, () => ({ pane: pane.id }))!;
    tab.focused = pane.id;
    this.panes = this.panes.filter((p) => p.id !== id);
    return pane;
  }

  /**
   * Terminals in tabs of up to maxPanes each, two by two (T9.2b): what
   * another window sent here. The last tab comes to the front.
   */
  openGroup(items: (TerminalTarget & OpenAs)[]) {
    // Four to a tab stays readable; more are a layout the user chooses.
    for (let i = 0; i < items.length; i += 4) {
      const group = items.slice(i, i + 4);
      const ids: number[] = [];
      const { ticket, disconnected, ...first } = group[0];
      const tab = this.open(first, 'terminal', { ticket, disconnected });
      ids.push(tab.focused);
      // 2: side by side; 3 and 4: a grid, the second row under each.
      const at: [number, Edge][] = [[0, 'right'], [0, 'bottom'], [1, 'bottom']];
      group.slice(1).forEach(({ ticket, disconnected, ...target }, j) => {
        const pane = this.#pane(target, 'terminal', { ticket, disconnected });
        this.#insert(tab, ids[at[j][0]], at[j][1], pane.id);
        ids.push(pane.id);
      });
      tab.focused = ids[0];
    }
  }

  /** The pane's reattach ticket, once. */
  takeTicket(id: number): string | undefined {
    const t = this.#tickets.get(id);
    this.#tickets.delete(id);
    return t;
  }

  /** Attaches the pane again to its own detached terminal (a move that did not happen). */
  reattach(id: number, ticket: string) {
    const pane = this.pane(id);
    if (!pane) return;
    this.#tickets.set(id, ticket);
    pane.disconnected = false;
    pane.generation++;
  }

  tab(id: number | null): TerminalTab | undefined {
    return this.tabs.find((t) => t.id === id);
  }

  tabOf(pane: number): TerminalTab | undefined {
    return this.tabs.find((t) => paneIds(t.layout).includes(pane));
  }

  pane(id: number): Pane | undefined {
    return this.panes.find((p) => p.id === id);
  }

  /** The tab's panes in layout order. */
  panesOf(tab: TerminalTab): Pane[] {
    return paneIds(tab.layout).flatMap((id) => this.pane(id) ?? []);
  }

  canSplit(tab: TerminalTab | undefined): boolean {
    return !!tab && paneIds(tab.layout).length < maxPanes;
  }

  #insert(tab: TerminalTab, at: number, edge: Edge, pane: number) {
    const dir = edge === 'left' || edge === 'right' ? 'row' : 'column';
    const after = edge === 'right' || edge === 'bottom';
    tab.layout = replace(tab.layout, at, (leaf) => ({
      dir,
      ratio: 0.5,
      a: after ? leaf : { pane },
      b: after ? { pane } : leaf,
    }))!;
    tab.focused = pane;
  }

  /**
   * Opens a terminal on target at the edge of pane `at`, which takes the
   * focus. Refused (null) past maxPanes. kind is 'telnet' only for a split
   * of a Telnet pane, whose target is a Telnet target (T9.7), 'local' for a
   * shell of this computer, 'vnc' and 'rdp' for a screen (R0.11, R0.19D) and 'tools' for
   * server tools beside their terminal (R0.15).
   */
  split(at: number, edge: Edge, target: TerminalTarget, kind: 'terminal' | 'telnet' | 'local' | 'vnc' | 'rdp' | 'tools' = 'terminal', as: OpenAs = {}): Pane | null {
    const tab = this.tabOf(at);
    if (!tab || !this.canSplit(tab)) return null;
    // A split always opens a terminal, also beside a files pane.
    const pane = this.#pane(target, kind, as);
    this.#insert(tab, at, edge, pane.id);
    return pane;
  }

  /**
   * Moves a one-pane tab's terminal, still connected, to the edge of pane
   * `at` in another tab; the tab it leaves closes.
   */
  moveTab(from: number, at: number, edge: Edge): boolean {
    const src = this.tab(from);
    const dst = this.tabOf(at);
    if (!src || !dst || src === dst || !isPane(src.layout) || !this.canSplit(dst)) return false;
    const pane = src.layout.pane;
    this.tabs.splice(this.tabs.indexOf(src), 1);
    this.#insert(dst, at, edge, pane);
    this.active = dst.id;
    return true;
  }

  /**
   * A new tab from a saved layout (T9.2d): the tree's panes, every one
   * disconnected until the user connects it. It comes to the front.
   */
  restore(root: Tree<RestoreTarget>, from: 'layout' | 'session' = 'layout'): TerminalTab {
    const build = (n: Tree<RestoreTarget>): Layout => {
      if ('pane' in n) {
        const { kind, serial, local, ...target } = n.pane;
        const pane = this.#pane(target, kind, { disconnected: true, serial, local });
        pane.restored = from;
        return { pane: pane.id };
      }
      return { dir: n.dir, ratio: clampRatio(n.ratio), a: build(n.a), b: build(n.b) };
    };
    const layout = build(root);
    this.tabs.push({ id: this.#next++, layout, focused: paneIds(layout)[0] });
    const tab = this.tabs[this.tabs.length - 1];
    this.active = tab.id;
    return tab;
  }

  /** Closes one pane and its terminal; its tab closes with its last pane. */
  closePane(id: number) {
    const tab = this.tabOf(id);
    if (!tab) return;
    const order = paneIds(tab.layout);
    const rest = replace(tab.layout, id, () => null);
    if (!rest) {
      this.close(tab.id);
      return;
    }
    tab.layout = rest;
    if (tab.focused === id) {
      const left = paneIds(rest);
      tab.focused = left[Math.min(order.indexOf(id), left.length - 1)];
    }
    this.panes = this.panes.filter((p) => p.id !== id);
    this.#tickets.delete(id);
  }

  /** Closes a tab and every pane in it. */
  close(id: number) {
    const i = this.tabs.findIndex((t) => t.id === id);
    if (i < 0) return;
    const gone = paneIds(this.tabs[i].layout);
    this.tabs.splice(i, 1);
    this.panes = this.panes.filter((p) => !gone.includes(p.id));
    for (const p of gone) this.#tickets.delete(p);
    if (this.active === id) this.active = this.tabs[Math.min(i, this.tabs.length - 1)]?.id ?? null;
  }

  /** The tab after (step 1) or before (step -1) the active one, wrapping, among those on show. */
  move(step: 1 | -1, among: TerminalTab[] = this.tabs) {
    const n = among.length;
    if (n === 0) return;
    const i = among.findIndex((t) => t.id === this.active);
    this.active = among[(i + step + n) % n].id;
  }

  /** Moves the active tab's focus to the next (1) or previous (-1) pane, wrapping. */
  focusNext(step: 1 | -1) {
    const tab = this.tab(this.active);
    if (!tab) return;
    const ids = paneIds(tab.layout);
    tab.focused = ids[(ids.indexOf(tab.focused) + step + ids.length) % ids.length];
  }

  /** Sets the ratio of the split at path, kept between minRatio and maxRatio. */
  resize(tabId: number, path: string, ratio: number) {
    const tab = this.tab(tabId);
    let n: Layout | undefined = tab?.layout;
    for (const step of path) n = n && !isPane(n) ? (step === 'a' ? n.a : n.b) : undefined;
    if (n && !isPane(n)) n.ratio = clampRatio(ratio);
  }

  /** Opens a new terminal in the pane (Reconnect, or Connect on a disconnected pane). */
  reconnect(id: number) {
    const pane = this.pane(id);
    if (!pane) return;
    this.#tickets.delete(id);
    pane.disconnected = false;
    pane.generation++;
  }

  /**
   * Opens a serial pane's port again (T10.5b2): port IDs change at every
   * listing, so the pane takes the new one with the checked settings.
   */
  reconnectSerial(id: number, serial: SerialPane, environment: Environment | null) {
    const pane = this.pane(id);
    if (!pane || pane.kind !== 'serial') return;
    pane.serial = serial;
    pane.endpointId = serial.portId;
    pane.environment = environment;
    this.reconnect(id);
  }
}
