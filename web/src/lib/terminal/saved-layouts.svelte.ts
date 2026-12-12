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
  pending = $state<SavedTab[][]>([]);
  pendingTotal = $state(0);
  #pendingWorkspace = '';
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
      const { dropped } = await restoreTabs(this.#api, this.#tabs, ws, main.tabs);
      this.notice = droppedNote(dropped);
      if (this.#desktop) {
        const windows = this.#windows as DesktopWindows;
        for (const w of rest) if (!(await windows.openRestored(ws, w.tabs, w.place))) break;
      } else if (rest.length) {
        this.#pendingWorkspace = ws;
        this.pending = rest.map((w) => w.tabs);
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
    const tabs = this.pending[0];
    if (!tabs) return;
    if ((this.#windows as MainWindows).openRestored(this.#pendingWorkspace, tabs)) this.pending = this.pending.slice(1);
  }

  /** Drops the windows still waiting for a click. */
  skipPending() {
    this.pending = [];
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
