// What the app shell offers the screens inside it (the command palette's
// sign-out), the light or dark theme and the left pane's width. Those two
// choices are all that is kept in localStorage; neither holds workspace data.
import { getContext, setContext } from 'svelte';

export interface Shell {
  /** Signs out on the web; locks (seals the vault) on desktop. */
  logout: () => void;
  /** Whether the signed-in user is an instance admin; the server still decides every call. */
  instanceAdmin: () => boolean;
  /** The signed-in user's ID; a pop-out binds what it remembers to it (T9.2b). */
  userId?: () => string | null;
  /** The signed-in user's name, which the membership routes take in the path. */
  username?: () => string | null;
  /** Reads the user's workspaces again, after one was created or joined, for the top bar. */
  membershipChanged?: () => void;
  /** The workspace screen says how many terminal and files panes are open. */
  terminalsOpen?: (count: number) => void;
  /**
   * Whether this is the desktop app (T8.D1): one local user, no password
   * login; terminals take a socket ticket and BMC panels open in the
   * default browser (T8.D2). Absent means the web app.
   */
  desktop?: () => boolean;
  /**
   * While something shown once is on screen (recovery codes), Log out and
   * the password form ask message first. Returns how to stop asking.
   */
  holdLeave?: (message: string) => () => void;
}

const key = Symbol('shell');

export function setShell(shell: Shell): Shell {
  return setContext(key, shell);
}

/** The context that setShell creates, for rendering a screen in a test. */
export function shellContext(shell: Shell): Map<symbol, Shell> {
  return new Map([[key, shell]]);
}

/** The shell, or undefined when a screen is rendered on its own (tests). */
export function getShell(): Shell | undefined {
  return getContext<Shell | undefined>(key);
}

export type Theme = 'light' | 'dark';

export const themeKey = 'lumarack-theme';

/** The theme on screen: the one chosen, else the system's. */
export function currentTheme(): Theme {
  const set = document.documentElement.dataset.theme;
  if (set === 'light' || set === 'dark') return set;
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

/** Applies the stored choice, if any; storage may be unavailable. */
export function applyStoredTheme() {
  let stored: string | null = null;
  try {
    stored = localStorage.getItem(themeKey);
  } catch {
    // Storage blocked: follow the system.
  }
  if (stored === 'light' || stored === 'dark') document.documentElement.dataset.theme = stored;
}

/** Switches between light and dark and remembers the choice. */
export function toggleTheme(): Theme {
  const next: Theme = currentTheme() === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try {
    localStorage.setItem(themeKey, next);
  } catch {
    // Kept for this page only.
  }
  return next;
}

export const paneWidthKey = 'lumarack-pane-width';
/** The left pane's width in pixels: its bounds and default. */
export const minPaneWidth = 224;
export const maxPaneWidth = 480;
export const defaultPaneWidth = 320;

export const clampPaneWidth = (w: number) => Math.round(Math.min(Math.max(w, minPaneWidth), maxPaneWidth));

/** The stored pane width, or the default; storage may be unavailable. */
export function storedPaneWidth(): number {
  let w = NaN;
  try {
    w = Number.parseInt(localStorage.getItem(paneWidthKey) ?? '', 10);
  } catch {
    // Storage blocked: the default.
  }
  return Number.isFinite(w) ? clampPaneWidth(w) : defaultPaneWidth;
}

export function storePaneWidth(w: number) {
  try {
    localStorage.setItem(paneWidthKey, String(clampPaneWidth(w)));
  } catch {
    // Kept for this page only.
  }
}
