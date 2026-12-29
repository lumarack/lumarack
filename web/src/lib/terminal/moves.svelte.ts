// Moving live terminals between the main window and pop-out windows
// (T9.2b). A move detaches each terminal on its socket (T9.2a), hands the
// reattach tickets to the one other window by postMessage, and that window
// attaches them; the old socket then closes as moved and its pane goes.
// A move that does not arrive in time is attached again where it was.
// On the desktop (T9.2c) Go opens the windows and the tickets go through
// its in-process handoff instead; see DesktopWindows and desktopLink.
import { SvelteMap } from 'svelte/reactivity';
import type { Api } from '../api';
import { sessionTabs, type SessionTab } from './last-session';
import { snapshot, windowPlacements, type Placement, type SavedTab } from './layouts';
import type { TerminalTabs } from './tabs.svelte';
import {
  channelMessageOf,
  fromWindow,
  handoffOf,
  isWindowId,
  mainWindowId,
  maxWindowPanes,
  newWindowId,
  openChannel,
  popoutPath,
  post,
  toDescriptor,
  type ChannelMessage,
  type PaneDescriptor,
  type PaneHandoff,
} from './windows';

/** A move the other window has not asked for in this long is undone (tickets last 30 s). */
export const moveDeadlineMs = 20_000;
/** How long a pop-out waits for its opener's panes. */
export const helloWaitMs = 10_000;
/**
 * A sent terminal that the other window has not attached this long after
 * the detach is attached here again, before its 30 s ticket expires: the
 * first attach wins on the server.
 */
export const reclaimAfterMs = 25_000;
const pollMs = 500;
/** How often a desktop pop-out asks for its handoff while it waits. */
const takePollMs = 250;

type Moves = { id: number; handoff: PaneHandoff | null; at: number }[];

/** How long a restored pop-out has to ask for its tabs (T9.2d). */
export const restoreWaitMs = 30_000;
/** How long saving a layout waits for the pop-outs to say what they hold. */
export const layoutWaitMs = 400;

/**
 * The main window's side of saved layouts (T9.2d), on the window channel.
 * Everything on it is IDs: hosts, endpoints, kinds and ratios.
 * - A pop-out opened to restore a layout asks for its tabs once; only the
 *   window that opened it has them, and gives them once.
 * - Saving asks every pop-out for its tabs in the workspace.
 */
export class LayoutLink {
  channel: BroadcastChannel | null = null;
  readonly #viaChannel: boolean;

  /**
   * viaChannel: the desktop, whose windows are not opener and child, gives
   * the tabs on the channel, to the window ID it offered. The web gives
   * them only by postMessage to the window it opened (take).
   */
  constructor(viaChannel: boolean) {
    this.#viaChannel = viaChannel;
  }
  #restores = new Map<string, { workspace: string; tabs: SavedTab[]; connect?: true; until: number }>();
  /** Each pop-out's arrangement, for the last session (R0.10). */
  readonly sessions = new SvelteMap<string, SessionTab[]>();
  #collect: ((w: string, tabs: SavedTab[]) => void) | null = null;

  /** Handles a layout message; false for any other. */
  handle(m: ChannelMessage): boolean {
    if (m.type === 'restore-ask') {
      if (!this.#viaChannel) return true;
      const r = this.take(m.window);
      if (r) this.channel?.postMessage({ type: 'restore', window: m.window, ...r });
      return true;
    }
    if (m.type === 'session') {
      if (m.tabs.length) this.sessions.set(m.window, m.tabs);
      else this.sessions.delete(m.window);
      return true;
    }
    if (m.type === 'gone') this.sessions.delete(m.window);
    if (m.type === 'layout') {
      this.#collect?.(m.window, m.tabs);
      return true;
    }
    return false;
  }

  /** Window w, about to open, gets these tabs when it asks. */
  offer(w: string, workspace: string, tabs: SavedTab[], connect = false) {
    // A plain copy: a state proxy cannot cross the channel.
    const copy = $state.snapshot(tabs);
    this.#restores.set(w, { workspace, tabs: copy, ...(connect ? { connect } : {}), until: Date.now() + restoreWaitMs });
  }

  withdraw(w: string) {
    this.#restores.delete(w);
  }

  /** The tabs offered to window w, once, while the offer lasts. */
  take(w: string): { workspace: string; tabs: SavedTab[]; connect?: true } | null {
    const r = this.#restores.get(w);
    this.#restores.delete(w);
    if (!r || Date.now() >= r.until) return null;
    const { until: _, ...given } = r;
    return given;
  }

  /** Each pop-out's tabs in the workspace, by window ID, from those that answer in time. */
  async collect(workspace: string, ms = layoutWaitMs): Promise<Map<string, SavedTab[]>> {
    const out = new Map<string, SavedTab[]>();
    if (!this.channel) return out;
    this.#collect = (w, tabs) => {
      if (tabs.length) out.set(w, tabs);
    };
    this.channel.postMessage({ type: 'layout-query', workspace });
    await new Promise((r) => setTimeout(r, ms));
    this.#collect = null;
    return out;
  }
}

/** Detaches the panes' terminals; each resolves to its handoff, or null when it could not detach. */
function detachAll(tabs: TerminalTabs, ids: number[]): Promise<Moves> {
  return Promise.all(
    ids.map(async (id) => {
      const pane = tabs.pane(id);
      const ticket = pane ? await tabs.sessions.get(id)?.detach() : null;
      return { id, handoff: pane && ticket ? { ...toDescriptor(pane), ticket } : null, at: Date.now() };
    }),
  );
}

/**
 * After the tickets went to the other window: a pane whose terminal is
 * still moving shortly before its ticket expires (the window closed, or
 * never took it) attaches it here again.
 */
function reclaimLater(tabs: TerminalTabs, moves: Moves) {
  for (const { id, handoff, at } of moves) {
    if (!handoff) continue;
    setTimeout(
      () => {
        if (tabs.sessions.get(id)?.phase === 'moving') tabs.reattach(id, handoff.ticket);
      },
      Math.max(0, at + reclaimAfterMs - Date.now()),
    );
  }
}

/** Whether every pane is a terminal whose session is connected, so it can move. */
export function canMove(tabs: TerminalTabs, ids: number[]): boolean {
  return ids.length > 0 && ids.every((id) => tabs.pane(id)?.kind === 'terminal' && tabs.sessions.get(id)?.phase === 'connected');
}

/** Whether w is a window this page opened. Reading a cross-origin opener throws: false. */
function openedBy(w: MessageEventSource, me: Window): boolean {
  try {
    return (w as Window).opener === me;
  } catch {
    return false;
  }
}

interface Pending {
  win: Window;
  moves: Promise<Moves>;
  timer: ReturnType<typeof setInterval>;
  deadline: number;
}

/** The main window's side: pops panes out, takes them back, lists pop-outs. */
export class MainWindows {
  /** Pop-outs that say what they hold: descriptors only, by window ID. */
  readonly others = new SvelteMap<string, PaneDescriptor[]>();
  readonly layouts = new LayoutLink(false);
  #tabs: TerminalTabs;
  #onReturn: () => void;
  #opened = new Map<string, Window>();
  #pending = new Map<string, Pending>();
  #channel: BroadcastChannel | null = null;

  /** onReturn runs when panes came back, so the page can show them. */
  constructor(tabs: TerminalTabs, onReturn: () => void = () => {}) {
    this.#tabs = tabs;
    this.#onReturn = onReturn;
  }

  /** Starts listening; returns the cleanup. */
  start(): () => void {
    const onMessage = (e: MessageEvent) => this.#message(e);
    window.addEventListener('message', onMessage);
    const ch = openChannel();
    this.#channel = ch;
    this.layouts.channel = ch;
    if (ch) {
      ch.onmessage = (e) => {
        const m = channelMessageOf(e.data);
        if (!m || this.layouts.handle(m)) return;
        if (m.type === 'state') {
          if (m.panes.length) this.others.set(m.window, m.panes);
          else this.others.delete(m.window);
        } else if (m.type === 'gone') {
          this.others.delete(m.window);
          this.#opened.delete(m.window);
        }
      };
      ch.postMessage({ type: 'query' });
    }
    return () => {
      window.removeEventListener('message', onMessage);
      ch?.close();
      for (const p of this.#pending.values()) clearInterval(p.timer);
    };
  }

  /**
   * Opens a pop-out for the panes, from the user's click (a browser opens
   * a window only then), and detaches their terminals for it.
   */
  popOut(ids: number[]): boolean {
    const tabs = this.#tabs;
    if (!canMove(tabs, ids)) return false;
    tabs.notice = '';
    const w = newWindowId();
    const win = window.open(`${popoutPath}?w=${w}`, `lumarack-${w}`, 'popup,width=960,height=640');
    if (!win) {
      tabs.notice = 'The browser blocked the new window. Allow pop-ups for this site, then try again.';
      return false;
    }
    this.#opened.set(w, win);
    const pending: Pending = {
      win,
      moves: detachAll(tabs, ids),
      deadline: Date.now() + moveDeadlineMs,
      // A window closed, or never ready in time: the terminals stay here.
      timer: setInterval(() => {
        if (win.closed || Date.now() > pending.deadline) void this.#undo(w);
      }, pollMs),
    };
    this.#pending.set(w, pending);
    return true;
  }

  /**
   * Opens a pop-out for a saved layout's window, from the user's click (a
   * browser opens one window per click). It shows the tabs disconnected.
   */
  openRestored(workspace: string, tabs: SavedTab[], connect = false): boolean {
    const w = newWindowId();
    this.layouts.offer(w, workspace, tabs, connect);
    const win = window.open(`${popoutPath}?w=${w}`, `lumarack-${w}`, 'popup,width=960,height=640');
    if (!win) {
      this.layouts.withdraw(w);
      this.#tabs.notice = 'The browser blocked the new window. Allow pop-ups for this site, then try again.';
      return false;
    }
    this.#opened.set(w, win);
    return true;
  }

  /** Window positions are the browser's, not saved on the web. */
  async placements(): Promise<Map<string, Placement>> {
    return new Map();
  }

  /** Brings a pop-out this page opened to the front; false when it cannot. */
  focus(w: string): boolean {
    const win = this.#opened.get(w);
    if (!win || win.closed) return false;
    win.focus();
    return true;
  }

  canFocus(w: string): boolean {
    const win = this.#opened.get(w);
    return !!win && !win.closed;
  }

  async #undo(w: string) {
    const p = this.#pending.get(w);
    if (!p) return;
    this.#pending.delete(w);
    clearInterval(p.timer);
    for (const { id, handoff } of await p.moves) if (handoff) this.#tabs.reattach(id, handoff.ticket);
  }

  async #message(e: MessageEvent) {
    const m = fromWindow(e, (src) => !!src && src !== window && ([...this.#opened.values()].includes(src as Window) || openedBy(src, window)));
    if (!m) return;
    if (m.type === 'lumarack.hello') {
      const p = this.#pending.get(m.window);
      if (!p) {
        // A window opened to restore a layout (T9.2d): its tabs go to that window only, once.
        const win = this.#opened.get(m.window);
        const r = win && e.source === win ? this.layouts.take(m.window) : null;
        if (r) post(win!, { type: 'lumarack.restore', window: m.window, ...r });
        return;
      }
      // Only the window opened for this move gets its tickets.
      if (e.source !== p.win) return;
      this.#pending.delete(m.window);
      clearInterval(p.timer);
      const moves = await p.moves;
      const panes = moves.flatMap((x) => x.handoff ?? []);
      if (panes.length) post(p.win, { type: 'lumarack.panes', window: m.window, panes });
      reclaimLater(this.#tabs, moves);
    } else if (m.type === 'lumarack.return') {
      this.#tabs.notice = '';
      this.#tabs.openGroup(m.panes);
      this.#onReturn();
    }
  }
}

export type PopoutState = 'waiting' | 'ready' | 'orphan' | 'invalid';

/** Opens a saved layout's tabs in a pop-out, disconnected (T9.2d); connect when recovering (R0.10). */
export type Restorer = (workspace: string, tabs: SavedTab[], connect?: boolean) => Promise<void>;
/** What a pop-out is given to restore. */
type Restored = (workspace: string, tabs: SavedTab[], connect?: boolean) => void;

const rememberKey = (w: string) => `lumarack.popout.${w}`;

/**
 * How a pop-out reaches the main window: its opener and postMessage on the
 * web (webLink), the desktop's window route and handoff (desktopLink).
 */
export interface PopoutLink {
  /** Whether the main window can take terminals back. */
  hasMain(): boolean;
  /** This window's panes, once; null when none came in time. */
  receive(w: string, signal: AbortSignal): Promise<PaneHandoff[] | null>;
  /** Hands panes back to the main window; false when that failed. */
  sendBack(w: string, panes: PaneHandoff[]): Promise<boolean>;
  /** Closes this window. */
  closeSelf(w: string): void;
  /**
   * Waits for a saved layout's tabs for this window (T9.2d), from the one
   * window that may give them; returns the cleanup.
   */
  awaitRestore(w: string, channel: BroadcastChannel | null, got: Restored): () => void;
}

/** The opener, while it is open. */
function openerOf(): Window | null {
  const o = window.opener as Window | null;
  return o && !o.closed ? o : null;
}

/** The web: the window that opened this one, by postMessage only (T9.2b). */
export const webLink: PopoutLink = {
  hasMain: () => openerOf() !== null,
  // Only the opener's postMessage counts: it answers the hello that receive sends.
  awaitRestore(w, _channel, got) {
    const onMessage = (e: MessageEvent) => {
      const m = fromWindow(e, (src) => src === window.opener);
      if (m?.type === 'lumarack.restore' && m.window === w) got(m.workspace, m.tabs, m.connect);
    };
    window.addEventListener('message', onMessage);
    return () => window.removeEventListener('message', onMessage);
  },
  receive(w, signal) {
    const opener = openerOf();
    if (!opener) return Promise.resolve(null);
    return new Promise((resolve) => {
      const done = (v: PaneHandoff[] | null) => {
        clearTimeout(timer);
        window.removeEventListener('message', onMessage);
        signal.removeEventListener('abort', abort);
        resolve(v);
      };
      const onMessage = (e: MessageEvent) => {
        const m = fromWindow(e, (src) => src === window.opener);
        if (m?.type === 'lumarack.panes' && m.window === w) done(m.panes);
      };
      const abort = () => done(null);
      window.addEventListener('message', onMessage);
      signal.addEventListener('abort', abort);
      const timer = setTimeout(() => done(null), helloWaitMs);
      post(opener, { type: 'lumarack.hello', window: w });
    });
  },
  async sendBack(w, panes) {
    const opener = openerOf();
    if (!opener) return false;
    post(opener, { type: 'lumarack.return', window: w, panes });
    return true;
  },
  closeSelf: () => window.close(),
};

/** Asks the desktop for window w's handoff until it comes, the wait ends or signal aborts. */
async function takeUntil(api: Api, w: string, ms: number, signal: AbortSignal): Promise<PaneHandoff[] | null> {
  const end = Date.now() + ms;
  while (!signal.aborted) {
    const res = await api.takeHandoff(w);
    if (res.ok) {
      const panes = res.data.map(handoffOf);
      // A malformed pane drops the whole handoff, as a malformed message does.
      return panes.length > 0 && panes.length <= maxWindowPanes && panes.every((p) => p) ? (panes as PaneHandoff[]) : null;
    }
    if (res.status !== 404 || Date.now() > end) return null;
    await new Promise((r) => setTimeout(r, takePollMs));
  }
  return null;
}

/**
 * The desktop (T9.2c): the windows are not opener and child. Tickets go
 * through Go's in-process handoff for one window, which that window takes
 * once; the channel only says that a handoff waits (no ticket). The main
 * window is open as long as the app is.
 */
export function desktopLink(api: Api, channel: () => BroadcastChannel | null): PopoutLink {
  return {
    hasMain: () => true,
    // No opener on the desktop: the channel, to this window's ID, which the
    // main window offered and answers once.
    awaitRestore(w, ch, got) {
      if (!ch) return () => {};
      const onMessage = (e: MessageEvent) => {
        const m = channelMessageOf(e.data);
        if (m?.type === 'restore' && m.window === w) got(m.workspace, m.tabs, m.connect);
      };
      ch.addEventListener('message', onMessage);
      ch.postMessage({ type: 'restore-ask', window: w });
      return () => ch.removeEventListener('message', onMessage);
    },
    receive: (w, signal) => takeUntil(api, w, helloWaitMs, signal),
    async sendBack(_w, panes) {
      const res = await api.giveHandoff(mainWindowId, panes);
      if (res.ok) channel()?.postMessage({ type: 'handoff', window: mainWindowId });
      return res.ok;
    },
    closeSelf: (w) => void api.closeWindow(w),
  };
}

/** The pop-out's side: asks for its panes, moves them back, says what it holds. */
export class PopoutWindow {
  state = $state<PopoutState>('waiting');
  /** Set by Close window: once the last pane has moved back, the window closes. */
  closing = $state(false);
  readonly id: string | null;
  #tabs: TerminalTabs;
  #user: string | null;
  #link: PopoutLink;
  #channel: BroadcastChannel | null = null;
  #restorer: Restorer | null;
  #restoring = false;
  #receiving: AbortController | null = null;

  /**
   * user: the signed-in user's ID, to which what this window remembers is
   * bound. link: webLink, or desktopLink on the desktop. restorer opens a
   * saved layout's tabs when the main window opened this one for that.
   */
  constructor(
    tabs: TerminalTabs,
    user: string | null,
    search: string = location.search,
    link: PopoutLink = webLink,
    restorer: Restorer | null = null,
  ) {
    this.#tabs = tabs;
    this.#user = user;
    this.#link = link;
    this.#restorer = restorer;
    const w = new URLSearchParams(search).get('w');
    this.id = isWindowId(w) ? w : null;
  }

  /** The window channel, once started (desktopLink sends on it). */
  get channel(): BroadcastChannel | null {
    return this.#channel;
  }

  hasMain(): boolean {
    return this.#link.hasMain();
  }

  /** Starts asking for this window's panes; returns the cleanup. */
  start(): () => void {
    const w = this.id;
    if (!w) {
      this.state = 'invalid';
      return () => {};
    }
    const ch = openChannel();
    this.#channel = ch;
    if (ch)
      ch.onmessage = (e) => {
        const m = channelMessageOf(e.data);
        if (m?.type === 'query') {
          this.announce();
          this.shareSession();
        }
        else if (m?.type === 'layout-query') {
          const tabs = snapshot(this.#tabs, m.workspace);
          if (tabs.length) ch.postMessage({ type: 'layout', window: w, tabs });
        }
      };
    const gone = () => ch?.postMessage({ type: 'gone', window: w });
    window.addEventListener('pagehide', gone);
    const stop = new AbortController();
    // The page unmounts without unloading only when the session ends (log
    // out, expiry): nothing of this user's stays for the next one.
    const cleanup = () => {
      stop.abort();
      window.removeEventListener('pagehide', gone);
      this.#forget();
      gone();
      ch?.close();
    };

    // A reload: the terminals ended with the old page; show where they were.
    const remembered = this.#remembered();
    if (remembered.length || !this.#link.hasMain()) {
      this.#orphan(remembered);
      return cleanup;
    }
    const receiving = new AbortController();
    this.#receiving = receiving;
    stop.signal.addEventListener('abort', () => receiving.abort());
    // Opened to restore a layout? Only the window that opened it answers.
    if (this.#restorer) {
      const off = this.#link.awaitRestore(w, ch, (ws, tabs, connect) => void this.#restore(ws, tabs, connect));
      stop.signal.addEventListener('abort', off);
    }
    void this.#link.receive(w, receiving.signal).then((panes) => {
      if (stop.signal.aborted || this.#restoring || this.state !== 'waiting') return;
      if (!panes) {
        this.#orphan([]);
        return;
      }
      this.#tabs.openGroup(panes);
      this.state = 'ready';
      this.announce();
    });
    return cleanup;
  }

  /** A saved layout's tabs for this window: they open disconnected, and nothing moves here. */
  async #restore(workspace: string, tabs: SavedTab[], connect?: boolean) {
    if (!this.#restorer || this.#restoring || this.state !== 'waiting') return;
    this.#restoring = true;
    this.#receiving?.abort();
    await this.#restorer(workspace, tabs, connect);
    this.state = 'ready';
    this.announce();
  }

  #orphan(panes: PaneDescriptor[]) {
    if (panes.length) this.#tabs.openGroup(panes.map((p) => ({ ...p, disconnected: true })));
    this.state = 'orphan';
    this.announce();
  }

  #remembered(): PaneDescriptor[] {
    try {
      const raw = sessionStorage.getItem(rememberKey(this.id!));
      const v: unknown = raw === null ? null : JSON.parse(raw);
      // Only the same user's panes, kept as { user, panes }.
      if (!this.#user || !v || typeof v !== 'object' || (v as { user?: unknown }).user !== this.#user) return [];
      const m = channelMessageOf({ type: 'state', window: this.id, panes: (v as { panes?: unknown }).panes });
      return m?.type === 'state' ? m.panes : [];
    } catch {
      return [];
    }
  }

  #forget() {
    try {
      if (this.id) sessionStorage.removeItem(rememberKey(this.id));
    } catch {
      // Storage refused: nothing was kept.
    }
  }

  /**
   * Tells the other windows what this one holds, and keeps it for a
   * reload of this window (sessionStorage: this window only, descriptors only).
   */
  announce() {
    const w = this.id;
    if (!w) return;
    // A descriptor is opened again as a terminal: a VNC screen (R0.11) is left
    // out, and comes back from the last session or a saved layout.
    const panes = this.#tabs.panes.filter((p) => p.kind !== 'vnc' && p.kind !== 'rdp' && p.kind !== 'tools').map(toDescriptor);
    try {
      if (panes.length && this.#user) sessionStorage.setItem(rememberKey(w), JSON.stringify({ user: this.#user, panes }));
      else sessionStorage.removeItem(rememberKey(w));
    } catch {
      // Storage refused: a reload shows nothing.
    }
    this.#channel?.postMessage({ type: 'state', window: w, panes });
  }

  /** Tells the main window how this one is arranged, for the last session (R0.10): IDs only. */
  shareSession(tabs: SessionTab[] = sessionTabs(this.#tabs)) {
    if (this.id) this.#channel?.postMessage({ type: 'session', window: this.id, tabs });
  }

  /** Moves the panes' terminals back to the main window. */
  async moveBack(ids: number[]): Promise<boolean> {
    const tabs = this.#tabs;
    const w = this.id;
    if (!w || !canMove(tabs, ids)) return false;
    if (!this.hasMain()) {
      tabs.notice = 'The main window is closed, so nothing can move back.';
      return false;
    }
    tabs.notice = '';
    const moves = await detachAll(tabs, ids);
    const panes = moves.flatMap((x) => x.handoff ?? []);
    if (panes.length && (await this.#link.sendBack(w, panes))) reclaimLater(tabs, moves);
    else {
      for (const { id, handoff } of moves) if (handoff) tabs.reattach(id, handoff.ticket);
      if (panes.length) tabs.notice = 'The terminals could not move back. Try again.';
      return false;
    }
    return true;
  }

  /**
   * Close window: moves every terminal back, then the window closes itself.
   * Panes that are not connected (a restored layout's) just close.
   */
  async close() {
    const tabs = this.#tabs;
    const ids = tabs.panes.filter((p) => !p.disconnected).map((p) => p.id);
    if (ids.length === 0 || !this.hasMain()) {
      if (this.id) this.#link.closeSelf(this.id);
      return;
    }
    if (!canMove(tabs, ids)) {
      tabs.notice = 'Only connected terminals can move back. Close the others first.';
      return;
    }
    this.closing = true;
    if (!(await this.moveBack(ids))) this.closing = false;
  }

  /** A pane's terminal moved to another window: the pane goes, and the window with its last. */
  moved(id: number) {
    const tabs = this.#tabs;
    tabs.closePane(id);
    this.announce();
    if (this.closing && tabs.panes.length === 0 && this.id) this.#link.closeSelf(this.id);
  }
}

/**
 * The desktop main window's side (T9.2c): asks Go for a pop-out window,
 * hands it the tickets through the in-process handoff, and takes back
 * what pop-outs return. It has the same surface as MainWindows.
 */
export class DesktopWindows {
  /** Pop-outs that say what they hold: descriptors only, by window ID. */
  readonly others = new SvelteMap<string, PaneDescriptor[]>();
  readonly layouts = new LayoutLink(true);
  #tabs: TerminalTabs;
  #api: Api;
  #onReturn: () => void;
  #channel: BroadcastChannel | null = null;
  #taking = false;

  constructor(tabs: TerminalTabs, api: Api, onReturn: () => void = () => {}) {
    this.#tabs = tabs;
    this.#api = api;
    this.#onReturn = onReturn;
  }

  /** Starts listening; returns the cleanup. */
  start(): () => void {
    const ch = openChannel();
    this.#channel = ch;
    this.layouts.channel = ch;
    if (ch) {
      ch.onmessage = (e) => {
        const m = channelMessageOf(e.data);
        if (!m || this.layouts.handle(m)) return;
        if (m.type === 'state') {
          if (m.panes.length) this.others.set(m.window, m.panes);
          else this.others.delete(m.window);
        } else if (m.type === 'gone') this.others.delete(m.window);
        else if (m.type === 'handoff' && m.window === mainWindowId) void this.#take();
      };
      ch.postMessage({ type: 'query' });
    }
    return () => ch?.close();
  }

  /** Takes what pop-outs handed back, and shows it. */
  async #take() {
    if (this.#taking) return;
    this.#taking = true;
    try {
      const res = await this.#api.takeHandoff(mainWindowId);
      if (!res.ok) return;
      const panes = res.data.map(handoffOf);
      if (panes.length === 0 || panes.length > maxWindowPanes || panes.some((p) => !p)) return;
      this.#tabs.notice = '';
      this.#tabs.openGroup(panes as PaneHandoff[]);
      this.#onReturn();
    } finally {
      this.#taking = false;
    }
  }

  /** Opens a pop-out window for the panes and moves their terminals there. */
  async popOut(ids: number[]): Promise<boolean> {
    const tabs = this.#tabs;
    if (!canMove(tabs, ids)) return false;
    tabs.notice = '';
    const w = newWindowId();
    const opened = await this.#api.openWindow('popout', w);
    if (!opened.ok) {
      tabs.notice = opened.message;
      return false;
    }
    const moves = await detachAll(tabs, ids);
    const panes = moves.flatMap((x) => x.handoff ?? []);
    const given = panes.length ? await this.#api.giveHandoff(w, panes) : null;
    if (!given?.ok) {
      // The terminals stay here; the empty window goes.
      for (const { id, handoff } of moves) if (handoff) tabs.reattach(id, handoff.ticket);
      void this.#api.closeWindow(w);
      if (given) tabs.notice = given.message;
      return false;
    }
    this.#channel?.postMessage({ type: 'handoff', window: w });
    reclaimLater(tabs, moves);
    return true;
  }

  /** Asks Go for a pop-out for a saved layout's window, at its place; it shows the tabs disconnected. */
  async openRestored(workspace: string, tabs: SavedTab[], place?: Placement, connect = false): Promise<boolean> {
    const w = newWindowId();
    this.layouts.offer(w, workspace, tabs, connect);
    const opened = await this.#api.openWindow('popout', w, place);
    if (!opened.ok) {
      this.layouts.withdraw(w);
      this.#tabs.notice = opened.message;
    }
    return opened.ok;
  }

  /** Where each pop-out window is, from Go. */
  placements(): Promise<Map<string, Placement>> {
    return windowPlacements(this.#api);
  }

  /** Go places and focuses the windows; the page cannot. */
  focus(_w: string): boolean {
    return false;
  }

  canFocus(_w: string): boolean {
    return false;
  }
}
