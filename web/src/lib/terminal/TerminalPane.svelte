<!--
  One terminal: the host and its environment above the screen (so every
  pane shows them), the connection state, split and close buttons, and
  xterm. Output is written to
  xterm as bytes and never rendered as HTML (T21); error texts are shown as
  text. A paste with a line break into a prod host asks first. A Telnet
  pane (T9.7) says it is unencrypted in its header and in a banner that
  stays, and never moves, broadcasts or asks for statistics. A serial pane
  (T10.5b2) says "Serial" with its port, host and environment (or that it
  has no host), shows its line settings, and sends a BREAK only after a
  confirmation; it never moves, broadcasts, splits or asks for statistics.
  A local pane (R0.11, desktop only) says "This computer" and has its own
  edge instead of an environment; its socket takes no query but the size,
  it never reconnects by itself, and it is never moved.
-->
<script lang="ts">
  import LayoutDashboard from '@lucide/svelte/icons/layout-dashboard';
  import AArrowDown from '@lucide/svelte/icons/a-arrow-down';
  import AArrowUp from '@lucide/svelte/icons/a-arrow-up';
  import Columns2 from '@lucide/svelte/icons/columns-2';
  import Wrench from '@lucide/svelte/icons/wrench';
  import Search from '@lucide/svelte/icons/search';
  import Sparkles from '@lucide/svelte/icons/sparkles';
  import Maximize2 from '@lucide/svelte/icons/maximize-2';
  import PictureInPicture from '@lucide/svelte/icons/picture-in-picture-2';
  import Highlighter from '@lucide/svelte/icons/highlighter';
  import Radio from '@lucide/svelte/icons/radio';
  import Undo2 from '@lucide/svelte/icons/undo-2';
  import Rows2 from '@lucide/svelte/icons/rows-2';
  import X from '@lucide/svelte/icons/x';
  import { onMount, tick, untrack } from 'svelte';
  import { getApi, type SocketTicket } from '../api';
  import { readClipboard, terminalPasteKeys } from '../clipboard';
  import { getShell } from '../shell';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import LocalBadges from '../local/LocalBadges.svelte';
  import { localTerminalPath } from '../local/local';
  import { hostFontSize, resolvedSettings, telnetTerminalPath, terminalPath } from '../workspace/api';
  import { getUserSettings, UserSettings } from '../settings/store.svelte';
  import type { Environment } from '../types';
  import { beep } from './bell';
  import LinkDialog from './LinkDialog.svelte';
  import PasteDialog from './PasteDialog.svelte';
  import { localPromptQuery, sshPromptQuery } from './prompt';
  import { checkLink, type Link } from './links';
  import { delays, Reconnector } from './reconnect.svelte';
  import SearchBar from './SearchBar.svelte';
  import {
    bauds,
    dataBitsList,
    flowLabels,
    flows,
    parities,
    parityLabels,
    serialQuery,
    serialTerminalPath,
    settingsText,
    stopBitsList,
    type SerialSettings,
  } from '../serial/serial';
  import { defaultFontSize, maxFontSize, minFontSize } from '../workspace/detail';
  import type { MacroRecorder } from '../macros/recorder.svelte';
  import { getHighlightRules } from './highlight-rules.svelte';
  import { dialogShown } from '../components/question';
  import { credentialCodes, hostKeyButton, hostKeyCodes, TerminalSession } from './session.svelte';
  import { getChangeLogin } from '../credentials/change-login';
  import SshAskForm from '../credentials/SshAsk.svelte';
  import { askCodes, SshAsk } from '../credentials/ssh-ask.svelte';
  import type { Edge, Inserter, Pane } from './tabs.svelte';
  import OwnTabButtons, { type OwnTab } from './OwnTabButtons.svelte';
  import type { Xterm } from './xterm';

  interface Props {
    pane: Pane;
    /** Opens the host's server tools (R0.15): SSH terminals only. */
    onTools?: () => void;
    /** Opens the host's page (R0.16): SSH terminals only. */
    onHostPage?: () => void;
    visible: boolean;
    /** The focused pane of a split tab: marked, and it takes the keyboard. */
    focused?: boolean;
    /** Changes when this pane is asked to take the keyboard again. */
    focusAsk?: number;
    /** Opens a terminal on the same host beside this one; absent at the pane limit. */
    onSplit?: (edge: Edge) => void;
    /** Closes this pane; absent when it is the tab's only pane. */
    onClose?: () => void;
    /** Move to own tab and Unsplit all; absent where they do not apply. */
    ownTab?: OwnTab;
    /** Told whether the server records this pane's terminal (T8.D3). */
    onRecording?: (recording: boolean) => void;
    /** Keys the workspace handles (tab shortcuts); xterm leaves them alone. */
    isShortcut: (e: KeyboardEvent) => boolean;
    onReconnect: () => void;
    onShowHostKey: () => void;
    /** Told this pane's terminal session, for the statistics bar (T9.1); null when it goes. */
    onSession?: (session: TerminalSession | null) => void;
    /** The directory the shell reports (OSC 7); null when another shell starts or the pane goes. */
    onDirectory?: (path: string | null) => void;
    /** How a macro's text reaches this terminal (T9.5); null when it goes. */
    onInserter?: (inserter: Inserter | null) => void;
    /** The pane's reattach ticket, if it takes over a detached terminal (T9.2b); asked once. */
    takeTicket?: () => string | undefined;
    /** Moves this pane to another window (Move to new window, or Move back in a pop-out); absent when it cannot. */
    onMove?: () => void;
    moveKind?: 'out' | 'back';
    /** The terminal moved to another window: the pane can go. */
    onMoved?: () => void;
    /** How this pane receives broadcast input (T9.4), or null outside a group. */
    broadcastMode?: 'line' | 'live' | null;
    /** Opens "Broadcast to…" with this pane chosen; absent without run_fleet. */
    onBroadcast?: () => void;
    /** What the user typed or pasted here, for live broadcast; never the terminal's own answers. */
    onTyped?: (data: string | Uint8Array<ArrayBuffer>) => void;
    /** Records a macro from what the user types here (R0.10, T102). */
    recorder?: MacroRecorder;
    /** Fills the app window with this pane (Alt+Shift+F); absent while it already does. */
    onMaximize?: () => void;
    /** Opens the assistant with the text the user selected here (R0.12); absent while it is off. */
    onExplain?: (text: string) => void;
  }

  let {
    pane: tab,
    visible,
    focused = false,
    focusAsk = 0,
    isShortcut,
    onSplit,
    onTools,
    onHostPage,
    onClose,
    ownTab,
    onRecording,
    onReconnect,
    onShowHostKey,
    onSession,
    onDirectory,
    onInserter,
    takeTicket,
    onMove,
    moveKind = 'out',
    onMoved,
    broadcastMode = null,
    onBroadcast,
    onTyped,
    recorder,
    onMaximize,
    onExplain,
  }: Props = $props();
  const changeLogin = getChangeLogin();

  /**
   * Set while a key or paste of the user is being handled, so that only
   * the input it makes is mirrored to the group: xterm also answers the
   * remote's queries by itself, and those answers must not reach the other
   * panes (T9.4).
   */
  let userInput = false;
  function byUser(run: () => void) {
    userInput = true;
    try {
      run();
    } finally {
      queueMicrotask(() => (userInput = false));
    }
  }

  const api = getApi();
  /** What is asked for when this host's connection lacks something (R0.19). */
  const ask = untrack(() => new SshAsk(api, { workspace: tab.workspace, hostId: tab.hostId, hostName: tab.hostName, endpointId: tab.endpointId }));
  /** The user's settings (R0.10); the defaults outside the app shell. */
  const settings = getUserSettings() ?? new UserSettings(null);
  /** Desktop (T8.D2): each socket needs a single-use ticket first. */
  const desktop = getShell()?.desktop?.() ?? false;
  const webview = getShell()?.webview?.() ?? desktop;
  let screen = $state<HTMLDivElement>();
  let session = $state<TerminalSession | null>(null);
  let ready = $state(false);
  /** Why the terminal cannot be drawn here, if it cannot. */
  let failure = $state('');
  let pasteText = $state<string | null>(null);
  let term = $state.raw<Xterm | null>(null);
  /** The user's highlighting rules (T9.6); absent outside the app shell, where the built-in ones apply. */
  const highlightRules = getHighlightRules();
  /** Highlighting in this pane only, for a program with its own colours (not stored). */
  let highlighting = $state(true);
  $effect(() => {
    const rules = highlightRules?.rules;
    if (term && rules) term.setHighlightRules(rules);
  });
  $effect(() => {
    term?.setHighlighting(highlighting);
  });
  /** The font size on screen: the host's terminal_font_size, then this pane's zoom (not stored). */
  let fontSize = $state(defaultFontSize);

  /** Whether the host sets the size, or the user zoomed: the user's default then does not apply. */
  let sized = false;
  $effect(() => {
    const size = settings.fontSize ?? defaultFontSize;
    if (!term || sized || size === untrack(() => fontSize)) return;
    fontSize = size;
    term.setFontSize(size);
    term.fit();
  });
  $effect(() => {
    term?.setOptions({ scrollback: settings.scrollback, cursorStyle: settings.cursorStyle, cursorBlink: settings.cursorBlink });
  });

  /** Zooms this pane only; the host's setting is unchanged. */
  function zoom(step: number) {
    const next = Math.min(maxFontSize, Math.max(minFontSize, fontSize + step));
    if (next === fontSize || !term) return;
    sized = true;
    fontSize = next;
    term.setFontSize(next);
    term.fit();
  }

  /** Pastes above this many characters are refused rather than queued. */
  const maxPaste = 1 << 20;
  let notice = $state('');

  const prod = $derived(tab.environment === 'prod');
  /** A Telnet pane (T9.7): fixed when the pane opens. */
  const telnet = $derived(tab.kind === 'telnet');
  /** A serial pane (T10.5b2): fixed when the pane opens. */
  const serial = $derived(tab.kind === 'serial' && !!tab.serial);
  /** A local pane (R0.11): fixed when the pane opens. */
  const local = $derived(tab.kind === 'local');
  const elevated = $derived(!!(session?.elevated || tab.local?.elevated));
  /** Telnet, serial and local sockets close on stats, group and detach messages, and a serial pane never splits. */
  const plain = $derived(telnet || serial || local);
  const split = $derived(serial ? undefined : onSplit);
  /** Telnet and serial panes have no window moves or MultiExec: the server would close the socket. */
  const move = $derived(plain ? undefined : onMove);
  const pickBroadcast = $derived(plain ? undefined : onBroadcast);
  /** The line settings on screen: the server's once connected, else what was asked. */
  const line = $derived(session?.settings ?? tab.serial?.settings ?? null);
  let breaking = $state(false);
  let tuning = $state<SerialSettings | null>(null);
  function confirmBreak() {
    breaking = false;
    session?.sendBreak();
  }
  function applyLine(event: SubmitEvent) {
    event.preventDefault();
    if (tuning) session?.applySettings(tuning);
    tuning = null;
  }
  const pathText = { direct: 'Direct from the Lumarack server.', jump: 'Through the SSH jump host: the unencrypted leg starts at the jump host.' };

  // A login that ended (idle or expired) returns the page to sign-in, which
  // closes every pane: the scrollback does not stay on an unattended screen.
  $effect(() => {
    const code = session?.ended?.code;
    if (code === 'session_ended' || code === 'expired') void api.send('GET', '/api/session');
  });
  const env = $derived(tab.environment ?? 'none');
  $effect(() => {
    if (session?.ended?.code === 'moved') onMoved?.();
  });
  $effect(() => {
    onRecording?.(session?.recording ?? false);
    return () => onRecording?.(false);
  });
  const clamp = (n: number, max: number) => Math.min(Math.max(Math.floor(n) || 1, 1), max);

  /**
   * Every paste of the user (keys, menu, drop or right click; never xterm's
   * own) comes here. ESC and C1 controls are dropped, so a paste cannot end
   * bracketed paste early (\e[201~); a line break or any other control
   * character (Ctrl-O runs the line in bash) asks first, on every host.
   * Above maxPaste is refused.
   */
  function onPaste(e: ClipboardEvent) {
    e.preventDefault();
    e.stopPropagation();
    pasteFrom(e.clipboardData?.getData('text/plain') ?? '');
  }

  /**
   * What of raw would be sent, and why it must not be. A fresh paste and one
   * edited in the confirmation both go through here.
   */
  function checkPaste(raw: string): { text: string; refused: string; asks: boolean } {
    const text = raw.replace(/[\x1b\x80-\x9f]/g, '');
    const asks = /[\x00-\x08\x0a-\x1f\x7f]/.test(text);
    let refused = '';
    if (text.length > maxPaste) refused = 'The paste is larger than 1 MiB and was not sent.';
    // Live broadcast (T9.4): a paste with line breaks or controls would run
    // on every member, prod ones included, audited by byte count only.
    else if (broadcastMode === 'live' && asks)
      refused = 'In live mode, a paste with line breaks or control characters is not sent. Use the broadcast line instead.';
    return { text, refused, asks };
  }

  function pasteFrom(raw: string) {
    const { text, refused, asks } = checkPaste(raw);
    used();
    notice = '';
    if (!text || session?.phase !== 'connected') return;
    if (refused) notice = refused;
    else if (asks) [pasteText, pasteFor] = [text, session];
    else byUser(() => term?.paste(text));
  }

  function confirmPaste(edited: string) {
    const waiting = pasteText !== null;
    pasteText = null;
    // Only into the session it was asked for: a reconnect is another shell.
    if (!waiting || session !== pasteFor || session?.phase !== 'connected') return;
    const { text, refused } = checkPaste(edited);
    notice = refused;
    if (text && !refused) byUser(() => term?.paste(text));
  }

  /** The session a waiting paste was asked for. */
  let pasteFor: TerminalSession | null = null;
  $effect(() => {
    if (session?.phase !== 'connected' || session !== pasteFor) pasteText = null;
  });

  /** The user did something in this pane (T100). */
  function used() {
    session?.active();
    reconnector.used();
  }

  const onPointer = (e: Event) => {
    used();
  };

  /** The mouse asked for the next context menu, not the keyboard's Menu key. */
  let rightPressed = false;

  /**
   * On mousedown, which the scrollbar suppresses together with its mouseup:
   * a press there must not wait for some later one and copy then.
   */
  const onPress = (e: MouseEvent) => {
    rightPressed = e.button === 2 || (e.button === 0 && e.ctrlKey);
    if (e.button === 0) pressed(e.shiftKey);
  };

  /**
   * Whether the left button's press selects here. While a program takes the
   * mouse, only Shift does: any other click leaves an older selection, whose
   * text the host can rewrite, and must not copy it (T100).
   */
  let selecting = false;

  /** The button may come up outside the pane, so the window is asked. */
  function pressed(shift: boolean) {
    selecting = !term?.mouseReporting || shift;
    window.addEventListener('mouseup', released);
  }

  function released(e: MouseEvent) {
    if (e.button !== 0) return;
    window.removeEventListener('mouseup', released);
    if (notice === noSelection) notice = '';
    if (settings.copyOnSelect && selecting) queueMicrotask(() => void copy(term?.selection() ?? ''));
  }

  // Terminal comforts (R0.10). Each needs the user's own key or mouse:
  // nothing the host prints can copy, paste or open anything (T100, T101).
  let searching = $state(false);
  let searchAsked = $state(0);
  let link = $state<Link | null>(null);
  let flash = $state(false);
  let flashTimer: ReturnType<typeof setTimeout> | undefined;

  function ring() {
    if (settings.bell === 'sound') beep();
    else if (settings.bell === 'visual') {
      flash = true;
      clearTimeout(flashTimer);
      flashTimer = setTimeout(() => (flash = false), 600);
    }
  }

  async function copy(text: string) {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      notice = 'The browser did not allow copying.';
    }
  }

  const noSelection = 'Select text in this terminal first.';

  /** Only what the user selected goes to the assistant, never the output by itself (T149). */
  function explain() {
    const text = term?.selection() ?? '';
    if (!text.trim()) {
      notice = noSelection;
      return;
    }
    if (notice === noSelection) notice = '';
    onExplain?.(text);
  }

  /**
   * The right mouse button pastes. A program that takes mouse clicks itself
   * (vim, tmux) gets this one too, as in other terminals; with Shift the
   * click is the terminal's again and pastes.
   */
  async function onContextmenu(e: MouseEvent) {
    const mouse = rightPressed;
    rightPressed = false;
    if (!settings.rightClickPaste || !mouse) return;
    e.preventDefault();
    if (term?.mouseReporting && !e.shiftKey) return;
    const asked = session;
    if (asked?.phase !== 'connected') return;
    const clip = await readClipboard(api, webview, `Press ${terminalPasteKeys()} to paste.`);
    // Only into the session it was asked for: a reconnect is another shell. And
    // not when the user went on in another pane or tab meanwhile.
    const now = document.activeElement?.closest('section.pane');
    if (session !== asked || !visible || dialogShown() || (now && now !== screen?.closest('section.pane'))) return;
    if ('problem' in clip) {
      notice = clip.problem;
      return;
    }
    pasteFrom(clip.text);
    if (pasteText === null) term?.focus();
  }

  /** Text dropped on the terminal is a paste; the app's own drags are not text. */
  function onDrop(e: DragEvent) {
    if (!e.dataTransfer?.types.includes('text/plain')) return;
    e.preventDefault();
    if (e.type === 'drop') pasteFrom(e.dataTransfer.getData('text/plain'));
  }

  /** Ctrl+Shift+F searches and Ctrl+Shift+C copies; true when the key was one of them. */
  function comfortKey(e: KeyboardEvent): boolean {
    if (!e.ctrlKey || !e.shiftKey || e.altKey || e.metaKey || (e.code !== 'KeyF' && e.code !== 'KeyC')) return false;
    e.preventDefault();
    if (e.type !== 'keydown') return true;
    if (e.code === 'KeyF') {
      searching = true;
      searchAsked++;
    } else void copy(term?.selection() ?? '');
    return true;
  }

  function closeSearch() {
    searching = false;
    term?.focus();
  }

  // Automatic reconnect (R0.10): SSH terminals only, into the same xterm.
  let open: ((login?: string) => Promise<void>) | null = null;
  let retrying = false;
  const reconnector = new Reconnector(() => void attempt());
  const separator = new TextEncoder().encode(
    // Modes the lost programs left on, then a line of the page's own.
    '\x1b[?1049l\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1006l\x1b[?2004l\x1b[?25h\x1b[0m\r\n--- Reconnected by Lumarack. This is a new session. ---\r\n',
  );

  async function attempt() {
    retrying = true;
    // The host, the right to it and its environment are read again.
    const res = await resolvedSettings(api, tab.workspace, { host: tab.hostId });
    if (!open || !retrying) return;
    if (!res.ok) {
      if (res.status === 401 || res.status === 403 || res.status === 404) stopReconnect();
      else reconnector.lost();
      return;
    }
    tab.environment = (res.data.environment.value as Environment | null) ?? null;
    await open();
  }

  function stopReconnect() {
    retrying = false;
    reconnector.stop();
  }

  $effect(() => {
    const s = session;
    const phase = s?.phase;
    if (!s) return;
    untrack(() => {
      if (phase === 'connected') {
        if (retrying) term?.write(separator);
        retrying = false;
        reconnector.connected();
        if (tab.kind === 'terminal') void ask.connected().then((said) => said && (notice = said));
      } else if (phase === 'closed') {
        ask.drop();
        if (tab.kind === 'terminal' && settings.reconnect && (s.lost || (retrying && s.unreached))) reconnector.lost();
        else stopReconnect();
      }
    });
  });
  $effect(() => {
    if (!settings.reconnect) untrack(stopReconnect);
  });

  onMount(() => {
    // A pane that waits for Connect opens nothing (T9.2b).
    if (tab.disconnected) return;
    let gone = false;
    let observer: ResizeObserver | undefined;
    const el = screen!;
    // An Enter still held from opening this pane must not run a typed line:
    // repeats pass only after a press made here.
    let enterPressed = false;
    const onKeydown = (e: KeyboardEvent) => {
      if (e.key !== 'Enter') return;
      if (!e.repeat) enterPressed = true;
      else if (!enterPressed) {
        e.preventDefault();
        e.stopPropagation();
      }
    };
    const onFocusout = () => (enterPressed = false);
    el.addEventListener('keydown', onKeydown, true);
    el.addEventListener('focusout', onFocusout);
    el.addEventListener('paste', onPaste, true);
    el.addEventListener('pointerdown', onPointer, true);
    el.addEventListener('mousedown', onPress, true);
    el.addEventListener('contextmenu', onContextmenu);
    el.addEventListener('dragover', onDrop);
    el.addEventListener('drop', onDrop);
    el.addEventListener('wheel', onPointer, { capture: true, passive: true });

    void highlightRules?.load();
    (async () => {
      // Read with the module, so the size costs no extra wait.
      // A serial pane without a host has no host settings to read.
      const size = tab.hostId ? hostFontSize(api, tab.workspace, tab.hostId) : Promise.resolve(null);
      const { createXterm, webglSupported } = await import('./xterm');
      const hostSize = await size;
      sized = hostSize !== null;
      fontSize = hostSize ?? settings.fontSize ?? defaultFontSize;
      if (gone) return;
      if (!webglSupported()) {
        failure = 'This browser cannot draw the terminal: WebGL 2 is turned off or not available.';
        return;
      }
      const t = await createXterm(el, fontSize);
      if (gone) {
        t.dispose();
        return;
      }
      term = t;
      t.fit();
      const sp = tab.serial;
      // The web has no local terminals: nothing is asked for there.
      if (local && !desktop) {
        failure = 'A local terminal opens only in the desktop app.';
        return;
      }
      const path = local
        ? localTerminalPath(tab.workspace, tab.local?.shellId ?? tab.endpointId)
        : serial && sp
          ? serialTerminalPath(tab.workspace, sp.portId)
          : telnet
            ? telnetTerminalPath(tab.workspace, tab.hostId, tab.endpointId)
            : terminalPath(tab.workspace, tab.hostId, tab.endpointId);
      const connect = async (login?: string) => {
        // Taken before any wait, so a remount never offers it twice. A Telnet
        // terminal is never detached, so it never has one.
        const reattach = plain ? undefined : takeTicket?.();
        let ticket: SocketTicket | undefined;
        if (webview) {
          // Bound to the exact path the upgrade will use (the query is not part of it).
          const res = await api.socketTicket(reattach ? `${path}/attach` : path);
          if (gone) return;
          if (!res.ok) {
            if (retrying) reconnector.lost();
            else failure = 'The terminal could not be opened. Reconnect to try again.';
            return;
          }
          ticket = res.data;
        }
        // Another shell: what the last one reported no longer holds.
        onDirectory?.(null);
        const cols = clamp(t.cols, 500);
        const rows = clamp(t.rows, 200);
        const s = reattach
          ? new TerminalSession(api.terminalAttachSocket(path, reattach, ticket), (d) => t.write(d), undefined, [cols, rows])
          : new TerminalSession(
              api.terminalSocket(
                path,
                cols,
                rows,
                ticket,
                // The prompt (R0.12): read now, so that a reconnect takes a new choice.
                serial && sp ? serialQuery(sp.settings, tab.hostId, sp.confirmProd) : local ? localPromptQuery() : telnet ? undefined : sshPromptQuery(),
                login,
              ),
              (d) => t.write(d),
              undefined,
              null,
              { telnet, serial, local },
            );
        session = s;
        onSession?.(s);
      };
      await connect();
      if (gone || !session) return;
      open = connect;
      // A macro's final text, which the user saw in the send dialog: a
      // paste (never mirrored to a live group), then Enter when run.
      onInserter?.({
        bracketedPaste: () => t.bracketedPaste,
        insert: (text, run, linesConfirmed = false) => {
          const s = session;
          if (s?.phase !== 'connected') return 'closed';
          // Read again now: the remote may have turned bracketed paste off
          // since the dialog opened, and then every LF runs its line.
          if (text.includes('\n') && !t.bracketedPaste && !linesConfirmed) return 'not_bracketed';
          s.active();
          reconnector.used();
          t.paste(text);
          if (run) s.input('\r');
          return 'sent';
        },
      });
      if (!serial) recorder?.register(tab.id, t);
      t.onLineFeed(() => recorder?.lineFeed(tab.id));
      t.onBell(ring);
      if (!telnet && !serial) t.onDirectory((dir) => onDirectory?.(dir));
      t.onLink((url) => (link = checkLink(url)));
      t.onData((d) => {
        // Before it is sent, so the mark is where its echo will begin.
        if (userInput) recorder?.typed(tab.id, d);
        session?.input(d);
        if (userInput && (!plain || local)) onTyped?.(d);
      });
      // Mouse reports in some modes: one byte per character. Never mirrored.
      t.onBinary((d) => session?.input(Uint8Array.from(d, (c) => c.charCodeAt(0) & 0xff)));
      t.onResize((c, r) => session?.resize(c, r));
      t.onKey((e) => {
        if (isShortcut(e) || comfortKey(e)) return false;
        if (e.type === 'keydown') used();
        if (e.type === 'keydown' || e.type === 'keypress') {
          userInput = true;
          queueMicrotask(() => (userInput = false));
        }
        return true;
      });
      t.onLost(() => {
        stopReconnect();
        session?.close({ code: 'display_lost', message: 'The browser stopped drawing the terminal. Reconnect to continue.' });
      });
      observer = new ResizeObserver(() => term?.fit());
      observer.observe(el);
      ready = true;
    })().catch(() => {
      if (!gone) failure = 'The terminal could not be loaded. Reload the page and try again.';
    });

    return () => {
      gone = true;
      observer?.disconnect();
      el.removeEventListener('keydown', onKeydown, true);
      el.removeEventListener('focusout', onFocusout);
      el.removeEventListener('paste', onPaste, true);
      el.removeEventListener('pointerdown', onPointer, true);
      el.removeEventListener('mousedown', onPress, true);
      window.removeEventListener('mouseup', released);
      el.removeEventListener('contextmenu', onContextmenu);
      el.removeEventListener('dragover', onDrop);
      el.removeEventListener('drop', onDrop);
      open = null;
      stopReconnect();
      clearTimeout(flashTimer);
      el.removeEventListener('wheel', onPointer, { capture: true });
      session?.close();
      onSession?.(null);
      onDirectory?.(null);
      onInserter?.(null);
      recorder?.unregister(tab.id);
      term?.dispose();
      term = null;
    };
  });

  // A tab that comes to the front fits its pane; its focused pane (or its
  // only one) takes the focus.
  $effect(() => {
    if (!visible || !ready) return;
    void focusAsk; // Asked for again while already in front.
    const take = focused || !onClose;
    void tick().then(() => {
      term?.fit();
      // Never behind a dialog: what is typed there is not for a shell.
      if (take && !dialogShown()) term?.focus();
    });
  });
</script>

<section
  class="pane"
  class:hidden={!visible}
  class:broadcast={!!broadcastMode}
  class:local
  aria-label="{local ? `Local terminal ${tab.hostName} on this computer${elevated ? ', Administrator' : ''}` : serial ? `Serial console on ${tab.endpoint}, ${tab.serial?.hostTied ? `host ${tab.hostName}` : 'no host'}` : `Terminal on ${tab.hostName}`}{telnet ? ', Telnet, unencrypted' : ''}{session?.recording ? ', recorded' : ''}{broadcastMode ? `, receives broadcast ${broadcastMode} input` : ''}"
>
  <header class="head edge-{local ? 'local' : env}" class:focused class:flash>
    <span class="label name">{tab.hostName}</span>
    {#if local}
      <LocalBadges {elevated} />
    {:else}
      <EnvironmentTag environment={tab.environment} />
    {/if}
    {#if telnet}
      <!-- T9.7 Decision 7: beside the environment, on every Telnet pane. -->
      <span class="telnet" title="Telnet is unencrypted and has no device identity.">
        <Badge status="warn" label="Telnet, unencrypted" />
      </span>
    {/if}
    {#if serial}
      <!-- T10.5b2: "Serial" in words on every serial pane, beside the environment (which says "no env" without a host). -->
      <Badge status="unknown" label="Serial" />
    {/if}
    {#if broadcastMode}
      <!-- T9.4: a member pane says so in words, beside the environment. -->
      <span class="bcast small" title="Input you broadcast reaches this terminal.">
        <Radio size={14} aria-hidden="true" />Broadcast: {broadcastMode}
      </span>
    {/if}
    {#if session?.recording}
      <!-- T8.D3: a recorded terminal says so in words, before any output. -->
      <span class="recording" title="The workspace's policy records this terminal's output. Admins and you can play it back.">
        <Badge status="warn" label="Recording" />
      </span>
    {/if}
    {#if !local}<span class="mono-small muted extra" title={tab.endpoint}>{tab.endpoint}</span>{/if}
    <span class="state small">
      {#if failure}
        <span role="alert">{failure}</span>
      {:else if tab.disconnected}
        <span role="status">Not connected</span>
      {:else if session?.phase === 'moving'}
        <span role="status">Moving to another window…</span>
      {:else if !session || session.phase === 'connecting'}
        <span role="status">Connecting…</span>
      {:else if notice}
        <span role="alert">{notice}</span>
      {:else if session.phase === 'connected'}
        <span role="status">Connected</span>
      {/if}
    </span>
    <button
      type="button"
      class="act"
      aria-label="Search in this terminal"
      title="Search (Ctrl+Shift+F). Ctrl+Shift+C copies the selection; Ctrl+click opens a link."
      disabled={!ready}
      onclick={() => ((searching = true), searchAsked++)}
    >
      <Search size={16} aria-hidden="true" />
    </button>
    {#if onExplain}
      <button
        type="button"
        class="act"
        aria-label="Explain selection: terminal on {tab.hostName}"
        title="Explain the selected text with the assistant"
        disabled={!ready}
        onclick={explain}
      >
        <Sparkles size={16} aria-hidden="true" />
      </button>
    {/if}
    <button
      type="button"
      class="act extra"
      aria-label="Smaller text in this pane ({fontSize})"
      title="Smaller text"
      disabled={!ready || fontSize <= minFontSize}
      onclick={() => zoom(-1)}
    >
      <AArrowDown size={16} aria-hidden="true" />
    </button>
    <button
      type="button"
      class="act extra"
      aria-label="Larger text in this pane ({fontSize})"
      title="Larger text"
      disabled={!ready || fontSize >= maxFontSize}
      onclick={() => zoom(1)}
    >
      <AArrowUp size={16} aria-hidden="true" />
    </button>
    <button
      type="button"
      class="act extra"
      aria-label="Highlight keywords in this pane"
      aria-pressed={highlighting}
      title={highlighting ? 'Keyword highlighting is on in this pane' : 'Keyword highlighting is off in this pane'}
      disabled={!ready}
      onclick={() => (highlighting = !highlighting)}
    >
      <Highlighter size={16} aria-hidden="true" />
    </button>
    {#if pickBroadcast}
      <button
        type="button"
        class="act"
        aria-label="Broadcast to…: terminal on {tab.hostName}"
        title="Broadcast to several terminals"
        disabled={session?.phase !== 'connected'}
        onclick={pickBroadcast}
      >
        <Radio size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if onHostPage && session?.phase === 'connected'}
      <button type="button" class="act extra" aria-label="Open the host page of {tab.hostName}" title="Host page: everything about this host" onclick={onHostPage}>
        <LayoutDashboard size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if onTools && session?.phase === 'connected'}
      <button type="button" class="act extra" aria-label="Server tools of {tab.hostName}" title="Server tools: Docker, services, cron and logs" onclick={onTools}>
        <Wrench size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if move}
      {@const label = moveKind === 'out' ? 'Move to new window' : 'Move back'}
      <button
        type="button"
        class="act extra"
        aria-label="{label}: terminal on {tab.hostName}"
        title={moveKind === 'out' ? 'Move to new window' : 'Move back to the main window'}
        onclick={move}
      >
        {#if moveKind === 'out'}<PictureInPicture size={16} aria-hidden="true" />{:else}<Undo2 size={16} aria-hidden="true" />{/if}
      </button>
    {/if}
    {#if onMaximize}
      <button type="button" class="act" aria-label="Maximize pane: {tab.hostName}" title="Maximize pane (Alt+Shift+F)" onclick={onMaximize}>
        <Maximize2 size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if split}
      <button type="button" class="act extra" aria-label="Split right: terminal on {tab.hostName}" title="Split right (Alt+Shift+=)" onclick={() => split('right')}>
        <Columns2 size={16} aria-hidden="true" />
      </button>
      <button type="button" class="act extra" aria-label="Split down: terminal on {tab.hostName}" title="Split down (Alt+Shift+-)" onclick={() => split('bottom')}>
        <Rows2 size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if ownTab}<OwnTabButtons {ownTab} name={tab.hostName} />{/if}
    {#if onClose}
      <button type="button" class="act" aria-label="Close pane on {tab.hostName}" title="Close pane (Alt+Shift+W)" onclick={onClose}>
        <X size={16} aria-hidden="true" />
      </button>
    {/if}
  </header>
  {#if telnet}
    <!-- T9.7 Decision 3: always shown, never dismissed. -->
    <div class="banner small" role="note">
      <p>Telnet is unencrypted. Anything you type, including passwords, can be read on the network.</p>
      {#if session?.phase === 'connected' && session.path}
        <p>{pathText[session.path]}</p>
      {/if}
    </div>
  {/if}
  {#if serial && tab.serial}
    <div class="banner small" role="note">
      <p>
        Serial console on <span class="mono-small">{tab.endpoint}</span>{#if line}: <span class="mono-small">{settingsText(line)}</span>{/if}.
        {#if !tab.serial.hostTied}No host is tied: the environment is not checked.{/if}
      </p>
      <span class="tools">
        <Button disabled={session?.phase !== 'connected' || !line} onclick={() => (tuning = line ? { ...line } : null)}>Line settings</Button>
        <Button disabled={session?.phase !== 'connected'} onclick={() => (breaking = true)}>Send BREAK</Button>
      </span>
    </div>
  {/if}
  {#if searching && term}
    {@const t = term}
    <SearchBar find={(q) => t.search(q)} show={(m) => t.showMatch(m)} onClose={closeSearch} asked={searchAsked} />
  {/if}
  <span class="lr-visually-hidden" aria-live="polite">{reconnector.announce}</span>
  {#if reconnector.waiting}
    <div class="ended">
      <p class="small">
        {session?.ended?.message} Reconnecting in {reconnector.waiting.seconds} s (attempt {reconnector.waiting.attempt} of {delays.length}).
      </p>
      <Button onclick={() => reconnector.now()}>Reconnect now</Button>
      <Button onclick={stopReconnect}>Stop</Button>
    </div>
  {:else if tab.disconnected && local}
    <div class="ended">
      <p class="small">A terminal of this computer. Nothing runs until you open it again.</p>
      <Button onclick={onReconnect}>Open again</Button>
    </div>
  {:else if tab.disconnected}
    <div class="ended">
      <p class="small">
        {tab.restored === 'session'
          ? 'From your previous session. Nothing is connected until you reconnect.'
          : tab.restored
            ? 'Restored from a saved layout. Nothing is connected until you connect.'
            : 'This terminal ended with its window. Connect opens a new one.'}
      </p>
      <Button onclick={onReconnect}>{tab.restored === 'session' ? 'Reconnect' : 'Connect'}</Button>
    </div>
  {:else if session?.phase === 'closed' && session.ended}
    {@const ended = session.ended}
    {#if tab.kind === 'terminal' && askCodes.includes(ended.code)}
      {#key session}
        <SshAskForm {ask} code={ended.code} message={ended.message} key_={ended.key} focused={visible && (focused || !onClose)} onRetry={(login) => (open ? void open(login) : onReconnect())} onShowHost={onShowHostKey} />
      {/key}
    {:else}
    <div class="ended">
      <p class="small" role="alert">{ended.message}</p>
      {#if !plain && hostKeyCodes.includes(ended.code)}
        <Button onclick={onShowHostKey}>{hostKeyButton(ended.code)}</Button>
      {:else if !plain && credentialCodes.includes(ended.code)}
        {#if changeLogin?.can(tab.workspace)}
          <Button
            variant="primary"
            onclick={() =>
              changeLogin.open({
                workspace: tab.workspace,
                hostId: tab.hostId,
                hostName: tab.hostName,
                endpointId: tab.endpointId,
                kind: 'ssh',
                refused: ended.code === 'auth_failed',
              })}>{ended.code === 'auth_failed' ? 'Enter the new login' : 'Enter a login'}</Button
          >
        {/if}
        <Button onclick={onShowHostKey}>Show host settings</Button>
      {/if}
      <Button onclick={onReconnect}>{local ? 'Open again' : 'Reconnect'}</Button>
    </div>
    {/if}
  {/if}
  <div class="screen" bind:this={screen}></div>
</section>

{#if breaking}
  <Dialog title="Send BREAK to {tab.endpoint}?" onClose={() => (breaking = false)}>
    <p class="lr-dialog__body">
      A BREAK halts some systems (Solaris and some appliances stop at their boot monitor) and is used for password recovery
      on network gear. It goes to {tab.endpoint}{tab.serial?.hostTied ? `, tied to ${tab.hostName}` : ', which has no host tied'}.
    </p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (breaking = false)}>Cancel</Button>
      <Button variant="danger" onclick={confirmBreak}>Send BREAK</Button>
    </div>
  </Dialog>
{/if}

{#if tuning}
  <Dialog title="Line settings for {tab.endpoint}" onClose={() => (tuning = null)}>
    <form class="lr-dialog__form" onsubmit={applyLine}>
      <div class="lr-field">
        <label class="lr-field__label" for="line-baud">Baud rate</label>
        <select id="line-baud" class="lr-input" bind:value={tuning.baud}>
          {#each bauds as b (b)}<option value={b}>{b}</option>{/each}
        </select>
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="line-bits">Data bits</label>
        <select id="line-bits" class="lr-input" bind:value={tuning.data_bits}>
          {#each dataBitsList as b (b)}<option value={b}>{b}</option>{/each}
        </select>
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="line-parity">Parity</label>
        <select id="line-parity" class="lr-input" bind:value={tuning.parity}>
          {#each parities as p (p)}<option value={p}>{parityLabels[p]}</option>{/each}
        </select>
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="line-stop">Stop bits</label>
        <select id="line-stop" class="lr-input" bind:value={tuning.stop_bits}>
          {#each stopBitsList as b (b)}<option value={b}>{b}</option>{/each}
        </select>
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="line-flow">Flow control</label>
        <select id="line-flow" class="lr-input" bind:value={tuning.flow}>
          {#each flows as f (f)}<option value={f}>{flowLabels[f]}</option>{/each}
        </select>
      </div>
      <div class="lr-dialog__actions">
        <Button onclick={() => (tuning = null)}>Cancel</Button>
        <Button type="submit" variant="primary">Apply</Button>
      </div>
    </form>
  </Dialog>
{/if}

{#if link}
  <LinkDialog {link} onClose={() => (link = null)} />
{/if}

{#if pasteText !== null}
  <PasteDialog text={pasteText} {prod} hostName={tab.hostName} onCancel={() => (pasteText = null)} onPaste={confirmPaste} />
{/if}

<style>
  .pane {
    /* A narrow pane keeps its header to the essentials (8 panes a tab). */
    container-type: inline-size;
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
    min-height: 0;
    background: var(--terminal-bg);
  }

  .hidden {
    display: none;
  }

  /* A broadcast member: an edge all round, in the broadcast token (T9.4). */
  .pane.broadcast {
    outline: 2px solid var(--broadcast);
    outline-offset: -2px;
  }

  .bcast {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
    padding: 0 var(--space-2);
    border: 1px solid var(--broadcast);
    border-radius: var(--radius-md);
    color: var(--broadcast);
  }

  .telnet {
    display: inline-flex;
  }

  /* The cleartext warning: the warn status colour on the raised surface. */
  .banner {
    padding: var(--space-2) var(--space-3);
    background: var(--bg-200);
    color: var(--ink-100);
    border-left: 4px solid var(--status-warn);
  }

  .banner p {
    margin: 0;
  }

  .banner {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .banner p {
    flex: 1;
  }

  .tools {
    display: inline-flex;
    gap: var(--space-2);
  }

  .head {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-3);
    background: var(--bg-100);
    border-bottom: 1px solid var(--border-100);
  }

  /* The environment's top edge, as on the tab; the word is in the tag. */
  .edge-prod {
    box-shadow: inset 0 3px 0 var(--env-prod);
  }

  .edge-staging {
    box-shadow: inset 0 3px 0 var(--env-staging);
  }

  .edge-lab {
    box-shadow: inset 0 3px 0 var(--env-lab);
  }

  .edge-local {
    box-shadow: inset 0 3px 0 var(--ink-100);
  }

  /* This computer, not a server (R0.11): a double edge down the pane. */
  .pane.local {
    border-left: var(--space-1) double var(--ink-100);
  }

  /* The focused pane of a split tab: the amber marker, as on the active tab. */
  .head.focused {
    border-bottom: 2px solid var(--accent);
  }

  /* The visual bell: the header lights up for a moment. */
  .head.flash {
    background: var(--accent-subtle);
  }

  .act {
    display: inline-flex;
    padding: var(--space-1);
    border: none;
    background: none;
    color: var(--ink-200);
    cursor: pointer;
    border-radius: var(--radius-md);
  }

  .act:hover:not(:disabled) {
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .act:disabled {
    cursor: default;
    opacity: 0.5;
  }

  .act[aria-pressed='true'] {
    color: var(--accent);
  }

  .act:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .name {
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }

  .muted,
  .state {
    color: var(--ink-200);
  }

  .state {
    margin-left: auto;
  }

  .ended {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-3);
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .ended p {
    margin: 0;
    flex: 1;
  }

  .screen {
    flex: 1;
    min-height: 0;
    padding: var(--space-2);
    overflow: hidden;
  }

  /* xterm's own scrollbar colours, which it would set in an inline <style> the CSP blocks. */
  .screen :global(.xterm .xterm-scrollable-element > .scrollbar > .slider) {
    background: var(--border-200);
  }

  /* Maximize shows the rest again; font size and highlighting are in Settings too. */
  @container (max-width: 30rem) {
    .extra {
      display: none;
    }
  }
</style>
