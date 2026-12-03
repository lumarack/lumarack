// The open terminal and files tabs of the page and the panes they are split into.
// They live in the workspace screen's memory only: a reload ends them (no
// reconnect across reloads in v1.0), and nothing about them is stored.
//
// Panes are kept in one flat list in the order they opened, and the page
// renders them from that list, so splitting, closing a neighbour or moving
// a pane into another tab never remounts a terminal (and never reconnects
// it). Each tab's layout only says where its panes go.
import type { Environment } from '../types';

export interface TerminalTarget {
  workspace: string;
  hostId: string;
  hostName: string;
  /** The host's resolved environment when the pane opened. */
  environment: Environment | null;
  endpointId: string;
  /** address:port, to tell two SSH endpoints of one host apart. */
  endpoint: string;
}

/** What a pane shows: a terminal, or the host's files over SFTP. */
export type PaneKind = 'terminal' | 'sftp';

export interface Pane extends TerminalTarget {
  id: number;
  kind: PaneKind;
  /** Raised by Reconnect, which opens a new terminal in the pane. */
  generation: number;
}

/** A pane, or two parts side by side ('row') or one above the other ('column'). */
export type Layout = { pane: number } | { dir: 'row' | 'column'; ratio: number; a: Layout; b: Layout };

export interface TerminalTab {
  id: number;
  layout: Layout;
  /** The pane that takes keys, shortcuts and splits. */
  focused: number;
}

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

export const maxPanes = 4;
export const minRatio = 0.2;
export const maxRatio = 0.8;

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
  /** Why a dropped host did not open, shown above the panes until the next drop. */
  notice = $state('');
  #next = 1;

  #pane(target: TerminalTarget, kind: PaneKind): Pane {
    this.panes.push({ ...target, kind, id: this.#next++, generation: 0 });
    // The state's own (proxied) object, which later changes go through.
    return this.panes[this.panes.length - 1];
  }

  /** A new tab with one pane on the target, in front. */
  open(target: TerminalTarget, kind: PaneKind = 'terminal'): TerminalTab {
    const pane = this.#pane(target, kind);
    this.tabs.push({ id: this.#next++, layout: { pane: pane.id }, focused: pane.id });
    const tab = this.tabs[this.tabs.length - 1];
    this.active = tab.id;
    return tab;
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
   * focus. Refused (null) past maxPanes.
   */
  split(at: number, edge: Edge, target: TerminalTarget): Pane | null {
    const tab = this.tabOf(at);
    if (!tab || !this.canSplit(tab)) return null;
    // A split always opens a terminal, also beside a files pane.
    const pane = this.#pane(target, 'terminal');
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
  }

  /** Closes a tab and every pane in it. */
  close(id: number) {
    const i = this.tabs.findIndex((t) => t.id === id);
    if (i < 0) return;
    const gone = paneIds(this.tabs[i].layout);
    this.tabs.splice(i, 1);
    this.panes = this.panes.filter((p) => !gone.includes(p.id));
    if (this.active === id) this.active = this.tabs[Math.min(i, this.tabs.length - 1)]?.id ?? null;
  }

  /** The tab after (step 1) or before (step -1) the active one, wrapping. */
  move(step: 1 | -1) {
    const n = this.tabs.length;
    if (n === 0) return;
    const i = this.tabs.findIndex((t) => t.id === this.active);
    this.active = this.tabs[(i + step + n) % n].id;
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

  reconnect(id: number) {
    const pane = this.pane(id);
    if (pane) pane.generation++;
  }
}
