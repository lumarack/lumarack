// Moving live terminals between the main window and pop-out windows
// (T9.2b). A move detaches each terminal on its socket (T9.2a), hands the
// reattach tickets to the one other window by postMessage, and that window
// attaches them; the old socket then closes as moved and its pane goes.
// A move that does not arrive in time is attached again where it was.
// The web app only: the desktop never calls window.open (T9.2c).
import { SvelteMap } from 'svelte/reactivity';
import type { TerminalTabs } from './tabs.svelte';
import {
  channelMessageOf,
  fromWindow,
  isWindowId,
  newWindowId,
  openChannel,
  popoutPath,
  post,
  toDescriptor,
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

type Moves = { id: number; handoff: PaneHandoff | null; at: number }[];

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
    if (ch) {
      ch.onmessage = (e) => {
        const m = channelMessageOf(e.data);
        if (m?.type === 'state') {
          if (m.panes.length) this.others.set(m.window, m.panes);
          else this.others.delete(m.window);
        } else if (m?.type === 'gone') {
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
      // Only the window opened for this move gets its tickets.
      if (!p || e.source !== p.win) return;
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

const rememberKey = (w: string) => `lumarack.popout.${w}`;

/** The pop-out's side: asks its opener for panes, moves them back, says what it holds. */
export class PopoutWindow {
  state = $state<PopoutState>('waiting');
  /** Set by Close window: once the last pane has moved back, the window closes. */
  closing = $state(false);
  readonly id: string | null;
  #tabs: TerminalTabs;
  #user: string | null;
  #channel: BroadcastChannel | null = null;

  /** user: the signed-in user's ID, to which what this window remembers is bound. */
  constructor(tabs: TerminalTabs, user: string | null, search: string = location.search) {
    this.#tabs = tabs;
    this.#user = user;
    const w = new URLSearchParams(search).get('w');
    this.id = isWindowId(w) ? w : null;
  }

  /** The opener, while it is open. */
  #opener(): Window | null {
    const o = window.opener as Window | null;
    return o && !o.closed ? o : null;
  }

  hasMain(): boolean {
    return this.#opener() !== null;
  }

  /** Starts the handshake; returns the cleanup. */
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
        if (channelMessageOf(e.data)?.type === 'query') this.announce();
      };
    const gone = () => ch?.postMessage({ type: 'gone', window: w });
    window.addEventListener('pagehide', gone);
    // The page unmounts without unloading only when the session ends (log
    // out, expiry): nothing of this user's stays for the next one.
    const cleanup = () => {
      window.removeEventListener('pagehide', gone);
      this.#forget();
      gone();
      ch?.close();
    };

    // A reload: the terminals ended with the old page; show where they were.
    const remembered = this.#remembered();
    const opener = this.#opener();
    if (remembered.length || !opener) {
      this.#orphan(remembered);
      return cleanup;
    }
    let timer: ReturnType<typeof setTimeout> | undefined = undefined;
    const onMessage = (e: MessageEvent) => {
      const m = fromWindow(e, (src) => src === window.opener);
      if (m?.type !== 'lumarack.panes' || m.window !== w || this.state !== 'waiting') return;
      clearTimeout(timer);
      this.#tabs.openGroup(m.panes);
      this.state = 'ready';
      this.announce();
    };
    window.addEventListener('message', onMessage);
    timer = setTimeout(() => {
      if (this.state === 'waiting') this.#orphan([]);
    }, helloWaitMs);
    post(opener, { type: 'lumarack.hello', window: w });
    return () => {
      clearTimeout(timer);
      window.removeEventListener('message', onMessage);
      cleanup();
    };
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
    const panes = this.#tabs.panes.map(toDescriptor);
    try {
      if (panes.length && this.#user) sessionStorage.setItem(rememberKey(w), JSON.stringify({ user: this.#user, panes }));
      else sessionStorage.removeItem(rememberKey(w));
    } catch {
      // Storage refused: a reload shows nothing.
    }
    this.#channel?.postMessage({ type: 'state', window: w, panes });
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
    const opener = this.#opener();
    if (opener && panes.length) {
      post(opener, { type: 'lumarack.return', window: w, panes });
      reclaimLater(tabs, moves);
    } else for (const { id, handoff } of moves) if (handoff) tabs.reattach(id, handoff.ticket);
    return panes.length > 0;
  }

  /** Close window: moves every terminal back, then the window closes itself. */
  async close() {
    const tabs = this.#tabs;
    const ids = tabs.panes.map((p) => p.id);
    if (ids.length === 0 || !this.hasMain()) {
      window.close();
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
    if (this.closing && tabs.panes.length === 0) window.close();
  }
}
