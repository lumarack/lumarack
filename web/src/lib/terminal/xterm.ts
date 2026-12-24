// The only module that touches xterm.js. It renders with the WebGL addon:
// xterm's DOM renderer inserts <style> elements, which the page CSP
// (style-src 'self') blocks (T21). Colours come from the terminal-* design
// tokens, read from CSS. The clipboard and the title stay off; a link (R0.10,
// T100) only tells the page, after a Ctrl or Cmd click, which asks first.
// Keyword highlighting (T9.6, highlight.ts) marks output with decorations,
// the one proposed xterm API this module turns on; nothing else here or
// in the output can reach it.
import { FitAddon } from '@xterm/addon-fit';
import { WebglAddon } from '@xterm/addon-webgl';
import { Terminal, type ITheme } from '@xterm/xterm';
import '@xterm/xterm/css/xterm.css';
import type { RecordSource } from '../macros/recorder.svelte';
import { readAt } from './buffer';
import { linksAt } from './links';
import { directoryOf } from './osc7';
import { searchRows, type Match } from './search';
import { attachHighlighter, type HighlightPalette, type HighlightRule } from './highlight';

export interface TerminalOptions {
  scrollback: number;
  cursorStyle: 'block' | 'bar' | 'underline';
  cursorBlink: boolean;
}

export interface Xterm extends RecordSource {
  setOptions(options: TerminalOptions): void;
  /** The host rang the bell. */
  onBell(f: () => void): void;
  /** The selected text, or ''. */
  selection(): string;
  search(query: string): Match[];
  /** Selects a match and scrolls to it. */
  showMatch(match: Match): void;
  /** The user Ctrl or Cmd clicked a link. Nothing else calls this. */
  onLink(f: (url: string) => void): void;
  /** The shell reported its directory (OSC 7): a checked path, still the host's words. */
  onDirectory(f: (path: string) => void): void;
  /** The terminal processed a line feed. */
  onLineFeed(f: () => void): void;
  write(data: Uint8Array): void;
  onData(f: (data: string) => void): void;
  onBinary(f: (data: string) => void): void;
  /** User keys only; return false to keep xterm from handling the key. */
  onKey(f: (e: KeyboardEvent) => boolean): void;
  /** Sends text as a paste (bracketed when the remote asked for it). */
  paste(text: string): void;
  /** The remote turned bracketed paste on (ESC[?2004h), so a paste waits for Enter (T9.5). */
  readonly bracketedPaste: boolean;
  /** The remote program takes mouse clicks itself (vim, tmux, htop). */
  readonly mouseReporting: boolean;
  fit(): void;
  readonly cols: number;
  readonly rows: number;
  onResize(f: (cols: number, rows: number) => void): void;
  /** The graphics context was lost; the terminal cannot draw any more. */
  onLost(f: () => void): void;
  focus(): void;
  /** Changes the font size; the caller fits the terminal again. */
  setFontSize(size: number): void;
  /** The user's highlighting rules (T9.6); the built-in ones until set. */
  setHighlightRules(rules: readonly HighlightRule[]): void;
  /** Turns highlighting on or off in this terminal only. */
  setHighlighting(on: boolean): void;
  dispose(): void;
}

/** Whether this browser can draw a terminal at all (WebGL 2). */
export function webglSupported(): boolean {
  try {
    const gl = document.createElement('canvas').getContext('webgl2');
    // A browser keeps only so many contexts (often 16) and drops the oldest,
    // a terminal's, to make another: the probe's own is given back at once.
    gl?.getExtension('WEBGL_lose_context')?.loseContext();
    return !!gl;
  } catch {
    return false;
  }
}

const names: [keyof ITheme, string][] = [
  ['background', 'bg'],
  ['foreground', 'fg'],
  ['cursor', 'cursor'],
  ['cursorAccent', 'bg'],
  ['selectionBackground', 'selection'],
  ['black', 'black'],
  ['red', 'red'],
  ['green', 'green'],
  ['yellow', 'yellow'],
  ['blue', 'blue'],
  ['magenta', 'magenta'],
  ['cyan', 'cyan'],
  ['white', 'white'],
  ['brightBlack', 'bright-black'],
  ['brightRed', 'bright-red'],
  ['brightGreen', 'bright-green'],
  ['brightYellow', 'bright-yellow'],
  ['brightBlue', 'bright-blue'],
  ['brightMagenta', 'bright-magenta'],
  ['brightCyan', 'bright-cyan'],
  ['brightWhite', 'bright-white'],
];

/** The theme on screen, from the terminal-* tokens. */
export function themeFromCSS(): ITheme {
  const css = getComputedStyle(document.documentElement);
  const theme: Record<string, string> = {};
  for (const [key, token] of names) theme[key] = css.getPropertyValue(`--terminal-${token}`).trim();
  return theme as ITheme;
}

/** The highlight colours, from design tokens chosen for contrast on the terminal background. */
export function highlightPaletteFromCSS(): HighlightPalette {
  const css = getComputedStyle(document.documentElement);
  const v = (name: string) => css.getPropertyValue(name).trim();
  return {
    danger: v('--terminal-red'),
    warning: v('--terminal-yellow'),
    success: v('--terminal-green'),
    info: v('--terminal-blue'),
    accent: v('--accent-text'),
  };
}

/** Creates a terminal with fontSize in CSS pixels (U1: the host's resolved terminal_font_size). */
export async function createXterm(el: HTMLElement, fontSize = 14): Promise<Xterm> {
  try {
    await document.fonts?.load(`${fontSize}px "JetBrains Mono"`);
  } catch {
    // The fallback monospace font still works.
  }
  let linked: (url: string) => void = () => {};
  /** Only a Ctrl or Cmd click follows a link; the hint says so while the pointer is on one. */
  const link = {
    activate: (e: MouseEvent, url: string) => {
      if (e.ctrlKey || e.metaKey) linked(url);
    },
    hover: () => (el.title = 'Ctrl+click or Cmd+click to open the link'),
    leave: () => el.removeAttribute('title'),
  };
  const term = new Terminal({
    fontFamily: '"JetBrains Mono", ui-monospace, monospace',
    fontSize,
    theme: themeFromCSS(),
    scrollback: 5000,
    // OSC 8 links: their real target goes to the same dialog. There is no
    // clipboard or web links addon, so OSC 52 and the like do nothing.
    linkHandler: link,
    // For registerDecoration only (T9.6): xterm gates it as proposed.
    allowProposedApi: true,
    // xterm logs parser state, which holds output, at its default level.
    logLevel: 'off',
  });
  const fit = new FitAddon();
  const webgl = new WebglAddon();
  term.loadAddon(fit);
  // Loaded before open, so xterm never creates its DOM renderer.
  term.loadAddon(webgl);
  term.open(el);
  const highlight = attachHighlighter(term, { palette: highlightPaletteFromCSS });
  term.registerLinkProvider({
    provideLinks: (line, done) =>
      done(
        linksAt(term.buffer.active, line - 1, term.cols).map(({ url, start, end }) => ({
          range: { start, end },
          text: url,
          activate: link.activate,
          hover: link.hover,
          leave: link.leave,
        })),
      ),
  });

  // Follow the light and dark theme.
  const retheme = () => {
    term.options.theme = themeFromCSS();
    highlight.refresh();
  };
  const observer = new MutationObserver(retheme);
  observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme', 'data-terminal-theme'] });
  const media = window.matchMedia?.('(prefers-color-scheme: dark)');
  media?.addEventListener('change', retheme);

  return {
    write: (data) => term.write(data),
    setOptions: (o) => Object.assign(term.options, o),
    onBell: (f) => void term.onBell(f),
    selection: () => term.getSelection(),
    search: (query) => searchRows(term.buffer.active, query, term.cols),
    showMatch: ({ row, col, length }) => {
      term.select(col, row, length);
      term.scrollToLine(Math.max(0, row - Math.floor(term.rows / 2)));
    },
    onLink: (f) => (linked = f),
    onData: (f) => void term.onData(f),
    onDirectory: (f) =>
      void term.parser.registerOscHandler(7, (data) => {
        const path = directoryOf(data);
        if (path !== null) f(path);
        return true;
      }),
    onLineFeed: (f) => void term.onLineFeed(f),
    altScreen: () => term.buffer.active.type === 'alternate',
    mark: () => {
      const x = term.buffer.active.cursorX;
      // A marker moves with its line when the scrollback is trimmed.
      const marker = term.buffer.active.type === 'alternate' ? undefined : term.registerMarker(0);
      if (!marker) return null;
      return {
        read: () => (marker.line < 0 ? null : readAt(term.buffer.normal, marker.line, x)),
        dispose: () => marker.dispose(),
      };
    },
    onBinary: (f) => void term.onBinary(f),
    onKey: (f) => term.attachCustomKeyEventHandler(f),
    paste: (text) => term.paste(text),
    get bracketedPaste() {
      return term.modes.bracketedPasteMode;
    },
    get mouseReporting() {
      return term.modes.mouseTrackingMode !== 'none';
    },
    fit: () => {
      if (el.clientWidth > 0 && el.clientHeight > 0) fit.fit();
    },
    get cols() {
      return term.cols;
    },
    get rows() {
      return term.rows;
    },
    onResize: (f) => void term.onResize((e) => f(e.cols, e.rows)),
    onLost: (f) => void webgl.onContextLoss(f),
    focus: () => term.focus(),
    setFontSize: (size) => (term.options.fontSize = size),
    setHighlightRules: (rules) => highlight.setRules(rules),
    setHighlighting: (on) => highlight.setEnabled(on),
    dispose: () => {
      observer.disconnect();
      media?.removeEventListener('change', retheme);
      highlight.dispose();
      term.dispose();
    },
  };
}

/** A read-only terminal that plays a recording (T8.D3). */
export interface XtermPlayer {
  /** Output as text; xterm parses it, it never becomes HTML. */
  write(data: string): void;
  reset(): void;
  resize(cols: number, rows: number): void;
  /** The user's highlighting rules (T9.6), read-only here; the built-in ones until set. */
  setHighlightRules(rules: readonly HighlightRule[]): void;
  dispose(): void;
}

/**
 * Creates a player: the same xterm, renderer, theme and protections as a
 * terminal (no links, clipboard or title; logging off), with input off.
 */
export async function createPlayer(el: HTMLElement, cols: number, rows: number): Promise<XtermPlayer> {
  try {
    await document.fonts?.load('14px "JetBrains Mono"');
  } catch {
    // The fallback monospace font still works.
  }
  const term = new Terminal({
    fontFamily: '"JetBrains Mono", ui-monospace, monospace',
    fontSize: 14,
    theme: themeFromCSS(),
    cols,
    rows,
    scrollback: 5000,
    disableStdin: true,
    cursorBlink: false,
    linkHandler: { activate: () => {} },
    // For registerDecoration only (T9.6).
    allowProposedApi: true,
    logLevel: 'off',
  });
  term.loadAddon(new WebglAddon());
  term.open(el);
  const highlight = attachHighlighter(term, { palette: highlightPaletteFromCSS });
  return {
    write: (data) => term.write(data),
    reset: () => term.reset(),
    resize: (c, r) => term.resize(c, r),
    setHighlightRules: (rules) => highlight.setRules(rules),
    dispose: () => {
      highlight.dispose();
      term.dispose();
    },
  };
}
