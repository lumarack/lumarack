// What the app shell offers the screens inside it (the command palette's
// sign-out), the theme and the left pane's width. Those choices are all that
// is kept in localStorage; none holds workspace data.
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

/** Whether a theme is a light or a dark one. */
export type Scheme = 'light' | 'dark';

/** The app's themes (design/tokens.json) and the scheme each one is. */
export const themeSchemes = {
  light: 'light',
  dark: 'dark',
  midnight: 'dark',
  paper: 'light',
  contrast: 'dark',
} as const satisfies Record<string, Scheme>;

export type Theme = keyof typeof themeSchemes;
export type ThemeChoice = Theme | 'system';

export const themeKey = 'lumarack-theme';
export const terminalThemeKey = 'lumarack-terminal-theme';

const isTheme = (v: unknown): v is Theme => typeof v === 'string' && Object.hasOwn(themeSchemes, v);

function remember(key: string, value: string | null) {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    // Kept for this page only.
  }
}

/** The light or dark of what is on screen: the chosen theme's, else the system's. */
export function currentScheme(): Scheme {
  const set = document.documentElement.dataset.theme;
  if (isTheme(set)) return themeSchemes[set];
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

/** Puts a theme on screen and remembers it on this device, for the sign-in page. */
export function applyTheme(choice: ThemeChoice) {
  const theme = isTheme(choice) ? choice : null;
  if (theme) document.documentElement.dataset.theme = theme;
  else delete document.documentElement.dataset.theme;
  remember(themeKey, theme);
}

/** Puts a terminal colour scheme on screen; 'app' follows the app's theme. */
export function applyTerminalTheme(id: string) {
  const scheme = id === 'app' || !/^[a-z-]{1,32}$/.test(id) ? null : id;
  if (scheme) document.documentElement.dataset.terminalTheme = scheme;
  else delete document.documentElement.dataset.terminalTheme;
  remember(terminalThemeKey, scheme);
}

/** Applies the choices stored on this device, if any; storage may be unavailable. */
export function applyStoredTheme() {
  let theme: string | null = null;
  let terminal: string | null = null;
  try {
    theme = localStorage.getItem(themeKey);
    terminal = localStorage.getItem(terminalThemeKey);
  } catch {
    // Storage blocked: follow the system.
  }
  if (isTheme(theme)) applyTheme(theme);
  if (terminal) applyTerminalTheme(terminal);
}

/** Switches between the light and the dark theme. The caller saves the answer to the user's settings. */
export function toggleTheme(): Theme {
  const next: Theme = currentScheme() === 'dark' ? 'light' : 'dark';
  applyTheme(next);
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
