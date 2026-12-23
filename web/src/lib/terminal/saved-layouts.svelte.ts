// The main window's saved layouts (T9.2d): save the current windows, tabs
// and panes of a workspace, restore them disconnected, rename, delete, and
// mark one to open at start. Restoring never connects anything (G11, T72).
import { errorText, type Api, type ApiResult } from '../api';
import {
  createLayout,
  deleteLayout,
  droppedNote,
  getLayout,
  listLayouts,
  maxLayoutWindows,
  restoreTabs,
  snapshot,
  updateLayout,
  type LayoutSummary,
  type Placement,
  type SavedLayout,
  type SavedTab,
  type SavedWindow,
} from './layouts';
import type { DesktopWindows, MainWindows } from './moves.svelte';
import type { TerminalTabs } from './tabs.svelte';

const nothingToSave = 'Nothing to save: open a terminal or files pane in this workspace first.';

export class SavedLayouts {
  /** The user's layouts in the workspace last listed; null until listed. */
  list = $state<LayoutSummary[] | null>(null);
  /** What the last restore left out, or why an action failed. */
  notice = $state('');
  busy = $state(false);
  /**
   * The web (T9.2 Decision 7): a page opens one window per click, so a
   * restored layout's other windows wait for their own click.
   */
  pending = $state<{ workspace: string; tabs: SavedTab[]; connect?: boolean }[]>([]);
  pendingTotal = $state(0);
  #api: Api;
  #tabs: TerminalTabs;
  #windows: MainWindows | DesktopWindows;
  #desktop: boolean;
  /** Workspaces whose open-at-start layout this page restored already. */
  #started = new Set<string>();

  constructor(api: Api, tabs: TerminalTabs, windows: MainWindows | DesktopWindows, desktop: boolean) {
    this.#api = api;
    this.#tabs = tabs;
    this.#windows = windows;
    this.#desktop = desktop;
  }

  async refresh(ws: string): Promise<string> {
    const res = await listLayouts(this.#api, ws);
    if (!res.ok) return errorText(res);
    this.list = res.data;
    return '';
  }

  /** The windows of the workspace now: the main window's tabs, then each pop-out's, with its place on the desktop. */
  async current(ws: string): Promise<SavedLayout | null> {
    const [others, places] = await Promise.all([this.#windows.layouts.collect(ws), this.#windows.placements()]);
    const windows: SavedWindow[] = [{ tabs: snapshot(this.#tabs, ws) }];
    for (const [w, tabs] of others) {
      if (windows.length >= maxLayoutWindows) break;
      const place = places.get(w);
      windows.push(place ? { place, tabs } : { tabs });
    }
    return windows.some((w) => w.tabs.length > 0) ? { windows } : null;
  }

  /** Runs an action that changes the list, then lists again; answers its error text, or ''. */
  async #change(ws: string, act: () => Promise<ApiResult<unknown>>): Promise<string> {
    if (this.busy) return '';
    this.busy = true;
    try {
      const res = await act();
      if (!res.ok) return errorText(res);
      return await this.refresh(ws);
    } finally {
      this.busy = false;
    }
  }

  /** Saves the current windows as a new layout. */
  async save(ws: string, name: string): Promise<string> {
    const layout = await this.current(ws);
    if (!layout) return nothingToSave;
    return this.#change(ws, () => createLayout(this.#api, ws, name, layout));
  }

  /** Replaces a layout's windows with the current ones. */
  async replace(ws: string, id: string): Promise<string> {
    const layout = await this.current(ws);
    if (!layout) return nothingToSave;
    return this.#change(ws, () => updateLayout(this.#api, ws, id, { layout }));
  }

  rename(ws: string, id: string, name: string): Promise<string> {
    return this.#change(ws, () => updateLayout(this.#api, ws, id, { name }));
  }

  /** Marks the layout to open, disconnected, when the workspace opens; the mark leaves any other. */
  setStart(ws: string, id: string, on: boolean): Promise<string> {
    return this.#change(ws, () => updateLayout(this.#api, ws, id, { openAtStart: on }));
  }

  remove(ws: string, id: string): Promise<string> {
    return this.#change(ws, () => deleteLayout(this.#api, ws, id));
  }

  /**
   * Restores a layout: the main window's tabs open here, every pane
   * disconnected. On the desktop the other windows open at once, at their
   * place; on the web each waits for its own click (openNext).
   */
  async restore(ws: string, id: string): Promise<string> {
    if (this.busy) return '';
    this.busy = true;
    try {
      const res = await getLayout(this.#api, ws, id);
      if (!res.ok) return errorText(res);
      const [main, ...rest] = res.data.windows;
      this.pending = [];
      this.pendingTotal = 0;
      // Only the desktop's main window brings local terminals back (R0.11).
      const { dropped, notes } = await restoreTabs(this.#api, this.#tabs, ws, main.tabs, this.#desktop);
      this.notice = [droppedNote(dropped), ...notes].filter(Boolean).join(' ');
      if (this.#desktop) {
        const windows = this.#windows as DesktopWindows;
        for (const w of rest) if (!(await windows.openRestored(ws, w.tabs, w.place))) break;
      } else if (rest.length) {
        this.pending = rest.map((w) => ({ workspace: ws, tabs: w.tabs }));
        this.pendingTotal = rest.length + 1;
      }
      return '';
    } finally {
      this.busy = false;
    }
  }

  /** The number of the window openNext opens, counting the main window as 1. */
  get nextWindow(): number {
    return this.pendingTotal - this.pending.length + 1;
  }

  /** Web: opens the next waiting window of a restored layout, from the user's click. */
  openNext() {
    const next = this.pending[0];
    if (!next) return;
    if ((this.#windows as MainWindows).openRestored(next.workspace, next.tabs, next.connect)) this.pending = this.pending.slice(1);
  }

  /**
   * The last session's pop-outs (R0.10), which connect. The desktop opens
   * them at once; a browser opens one per click, so the first is tried now.
   */
  async openRecovered(windows: { workspace: string; tabs: SavedTab[]; place?: Placement }[]) {
    if (this.#desktop) {
      const desktop = this.#windows as DesktopWindows;
      for (const w of windows) if (!(await desktop.openRestored(w.workspace, w.tabs, w.place, true))) break;
      return;
    }
    this.pending = windows.map((w) => ({ workspace: w.workspace, tabs: w.tabs, connect: true }));
    this.pendingTotal = windows.length + 1;
    this.openNext();
  }

  /** The windows' places, for the last session. */
  placements() {
    return this.#windows.placements();
  }

  /** Drops the windows still waiting for a click; on a workspace switch, only a layout's. */
  skipPending(recovered = true) {
    this.pending = recovered ? [] : this.pending.filter((w) => w.connect);
  }

  /**
   * When a workspace opens: restores the layout marked "open at start",
   * once per workspace for this page. The mark is opt-in (T9.2 Decision 7).
   */
  async openAtStart(ws: string) {
    if (this.#started.has(ws)) return;
    this.#started.add(ws);
    const res = await listLayouts(this.#api, ws);
    if (!res.ok) return;
    this.list = res.data;
    const start = res.data.find((l) => l.openAtStart);
    if (start) {
      const err = await this.restore(ws, start.id);
      if (err) this.notice = err;
    }
  }
}
