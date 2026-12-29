// One terminal's WebSocket (T3.2a protocol): binary frames carry input and
// output, text frames carry JSON control messages. Output goes only to the
// caller's write (xterm), never into state, a store or a log; error and
// close texts are constants from the server or from this file, shown as text.

/** Below the server's 64 KiB message limit, with the frame's tag byte. */
export const chunkBytes = 32 << 10;

/**
 * Every input frame starts with a tag (T9.4): typed input, or a mirror
 * frame of live MultiExec, which the server takes only on a terminal in a
 * live group and otherwise drops.
 */
export const frameTyped = 0x00;
export const frameMirror = 0x01;
/** Activity is reported at most this often; the server checks every 15 s. */
export const activeEveryMs = 15_000;

import { lockedKeyOf, type LockedKey } from '../api';
import { isGroupId, groupStates, liveReasons, leaveReasons, joinCodes, type GroupState } from './multiexec';
import { finalStates, samples, statsOf, type HostStats, type StatsState } from './stats';
import { settingsOf, type SerialSettings } from '../serial/serial';
import { isTicket } from './windows';

/** moving: the terminal was given up to another window (T9.2b); nothing is sent. */
export type Phase = 'connecting' | 'connected' | 'moving' | 'closed';

/** Why a terminal closed: a constant text and, for host keys, the code. */
export interface Ended {
  code: string;
  message: string;
  /** The key whose passphrase is asked for (key_locked). */
  key?: LockedKey;
}

/** Codes whose message points at the host key section of the detail panel. */
export const hostKeyCodes = ['host_key_unconfirmed', 'host_key_changed', 'host_key_type', 'new_address'];
/** The button that leads there. */
export const hostKeyButton = (code: string) => (code === 'new_address' ? 'Confirm address…' : 'Show host key');
/** Codes of a missing or refused credential, which the host's settings name. */
export const credentialCodes = ['no_credential', 'auth_failed'];
/** The same of a jump host in front of the host, whose own login is not at fault. */
export const jumpLoginCodes = ['jump_no_credential', 'jump_auth_failed'];
/** The same for a VNC endpoint's stored password. */
export const vncPasswordCodes = ['password_rejected', 'credential_unusable', 'no_stored_password'];

/** The end reasons the server sends as the close reason (T3.2a item 2). */
const endTexts: Record<string, string> = {
  client_closed: 'The terminal was closed.',
  remote_exit: 'The shell on the host ended.',
  session_ended: 'Your session ended. Log in again to reconnect.',
  access_revoked: 'You no longer have access to this host.',
  sealed: 'The vault was sealed.',
  expired: 'Your session expired. Log in again to reconnect.',
  keepalive: 'The host stopped answering.',
  shutdown: 'The server is shutting down.',
  pin_revoked: 'Closed: the address or the confirmed host key of this host, or of a jump host, changed. Check the host key, then reconnect.',
  error: 'The connection was lost or the server failed. If it happens again, check the server log.',
  recording_failed: 'The terminal had to be recorded and its recording stopped (a limit or disk space). It was closed.',
  recording_unavailable: 'This terminal must be recorded, but recording is unavailable. Ask an admin.',
  detach_expired: 'The terminal was not moved to another window in time and was closed.',
  moved: 'The terminal moved to another window.',
  // Telnet (T9.7).
  telnet_disabled: 'Telnet was turned off for this workspace.',
  target_changed: 'The Telnet target was changed or removed.',
  idle: 'The Telnet connection was closed after 15 minutes without traffic.',
  remote_closed: 'The device closed the connection.',
  // Serial (T10.5b2). busy, gone, permission_denied, unsupported and
  // too_many_sessions refuse the upgrade, so they never reach a close reason.
  locked: 'The app was locked.',
  quit: 'The app was closed.',
  closed: 'The serial port was closed.',
  device: 'The serial port is gone. Check the cable.',
  device_lost: 'The serial port is gone. Check the cable.',
  gone: 'The serial port is gone. Check the cable.',
};

/** A local terminal's own words for the reasons that mean something else there (R0.11). */
const localTexts: Record<string, string> = {
  remote_exit: 'The shell ended.',
  access_revoked: 'Local terminals were turned off, or you no longer have access.',
  session_ended: 'Your session ended or the app was locked.',
  error: 'The shell was closed after an error. See the app’s log.',
  '': 'The connection to the app was lost.',
};

/** How a Telnet terminal reached its device (T9.7 Decision 4), as the server said. */
export type TelnetPath = 'direct' | 'jump';

const lostText = 'The connection to the server was lost.';
const failedText = 'The terminal could not connect to the server.';

/** Text for a close without an error message; unknown reasons are not shown. */
export function endText(reason: string, connected: boolean): string {
  return endTexts[reason] ?? (connected ? lostText : failedText);
}

/** Splits input into frames of at most chunkBytes of UTF-8, each after the tag. */
export function chunks(data: string | Uint8Array<ArrayBuffer>, tag = frameTyped): Uint8Array<ArrayBuffer>[] {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const out: Uint8Array<ArrayBuffer>[] = [];
  for (let i = 0; i < bytes.length; i += chunkBytes) {
    const part = bytes.subarray(i, i + chunkBytes);
    const frame = new Uint8Array(part.length + 1);
    frame[0] = tag;
    frame.set(part, 1);
    out.push(frame);
  }
  return out;
}

/** The last line of output kept for prompt detection, in characters. */
const tailChars = 256;

/**
 * Whether a terminal's last output line ends like a password prompt
 * (T9.4 Decision 3): "Password:", "[sudo] password for ann:",
 * "Enter passphrase for key …:". Escape sequences are dropped first.
 */
export function looksLikePasswordPrompt(tail: string): boolean {
  const line = tail
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\x1b\][^\x07\x1b]*(\x07|\x1b\\)?/g, '')
    .split(/\r\n|\r|\n/)
    .pop()!
    .trimEnd();
  return /pass(word|phrase)[^:]{0,80}:$/i.test(line) || /password for \S+$/i.test(line);
}

function parse(text: string): Record<string, unknown> | null {
  if (text.length > 1024) return null;
  try {
    const v: unknown = JSON.parse(text);
    return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export class TerminalSession {
  phase = $state<Phase>('connecting');
  ended = $state<Ended | null>(null);
  /** The server records this terminal (T8.D3); known before any output. */
  recording = $state(false);
  /** The latest host statistics sample (T9.1), numbers checked again here. */
  stats = $state<HostStats | null>(null);
  /** The latest samples, for the graphs (R0.10): memory only, gone with the pane. */
  history = $state.raw<HostStats[]>([]);
  /** Why there is no sample, if the server said. */
  statsState = $state<StatsState | null>(null);
  /** This terminal's MultiExec group (T9.4), as the server last said; null outside any. */
  group = $state<GroupState | null>(null);
  /** The last output line looks like a password prompt (a boolean, never the output). */
  passwordPrompt = $state(false);
  /**
   * A connected terminal that dropped with no reason, or for keepalive or a
   * server error (R0.10): the only ending automatic reconnect follows.
   */
  lost = false;
  /** An attempt that failed only because the server or host could not be reached. */
  unreached = false;
  /** A Telnet terminal's path once connected (T9.7); null for SSH or before. */
  path = $state<TelnetPath | null>(null);
  /**
   * A Telnet terminal (T9.7): its socket has no window moves, MultiExec or
   * statistics, and the server closes it on those messages, so none is sent.
   */
  readonly telnet: boolean;
  /**
   * A serial terminal (T10.5b2): like Telnet it has no window moves,
   * MultiExec or statistics (the server closes the socket on those), and
   * it takes a confirmed BREAK and live line settings.
   */
  readonly serial: boolean;
  /**
   * A terminal of this computer (R0.11): like serial, its socket has no
   * window moves, MultiExec or statistics; the page fans broadcast input out
   * to it itself.
   */
  readonly local: boolean;
  /** A local terminal's shell runs as administrator, as the server said. */
  elevated = $state(false);
  /** A local terminal added to a broadcast group watches for password prompts. */
  #watching = false;
  /** A serial terminal's port label and line settings once connected, as the server said (checked again). */
  port = $state('');
  settings = $state<SerialSettings | null>(null);
  /** The output's last characters, for prompt detection only; never state or a log. */
  #tail = '';
  #decoder = new TextDecoder();

  #socket: WebSocket | null;
  #write: (data: Uint8Array) => void;
  #error: Ended | null = null;
  #lastActive = -Infinity;
  #now: () => number;
  /** Whether the bar wants statistics, and what the server was last told. */
  #statsWanted = false;
  #statsSent = false;

  /** Resolves the detach with the reattach ticket, or null. */
  #detached: ((ticket: string | null) => void) | null = null;
  /** An attached terminal's window size, sent once connected. */
  #resizeTo: [number, number] | null;

  /**
   * socket is null when there is no session to open it with. resizeTo is
   * for an attach (T9.2b): the new window's size, sent once the server says
   * the terminal is attached, so full-screen programs redraw.
   */
  constructor(
    socket: WebSocket | null,
    write: (data: Uint8Array) => void,
    now: () => number = () => Date.now(),
    resizeTo: [number, number] | null = null,
    { telnet = false, serial = false, local = false }: { telnet?: boolean; serial?: boolean; local?: boolean } = {},
  ) {
    // telnet marks a Telnet terminal (T9.7), serial a serial one (T10.5b2).
    this.telnet = telnet;
    this.serial = serial;
    this.local = local;
    this.#socket = socket;
    this.#write = write;
    this.#now = now;
    this.#resizeTo = resizeTo;
    if (!socket) {
      this.#end({ code: 'session_ended', message: endTexts.session_ended });
      return;
    }
    socket.onmessage = (e) => this.#message(e);
    socket.onclose = (e) => this.#closed(e);
  }

  #message(e: MessageEvent) {
    if (Object.prototype.toString.call(e.data) === '[object ArrayBuffer]') {
      // Output only after the server said the shell is open; what precedes
      // the detached message still belongs to this screen.
      if (this.phase === 'connected' || this.phase === 'moving') {
        const bytes = new Uint8Array(e.data);
        this.#write(bytes);
        if (this.group || this.#watching) this.#watchPrompt(bytes);
      }
      return;
    }
    if (typeof e.data !== 'string') return;
    const m = parse(e.data);
    if (m?.type === 'connected' && this.phase === 'connecting') {
      this.recording = m.recording === true;
      if (this.telnet && (m.path === 'direct' || m.path === 'jump')) this.path = m.path;
      if (this.local) this.elevated = m.elevated === true;
      if (this.serial) {
        if (typeof m.port === 'string') this.port = m.port.slice(0, 128);
        this.settings = settingsOf(m.settings);
      }
      this.phase = 'connected';
      const size = this.#resizeTo;
      this.#resizeTo = null;
      if (size) {
        // A changed size makes the shell's programs redraw; the same size
        // would not reach them.
        if (size[1] > 1) this.resize(size[0], size[1] - 1);
        this.resize(size[0], size[1]);
      }
      this.#syncStats();
    } else if (m?.type === 'detached' && this.phase === 'moving') {
      this.#resolveDetach(isTicket(m.ticket) ? m.ticket : null);
    } else if (m && this.phase === 'connected' && m.type === 'stats') {
      const st = statsOf(m);
      if (!st || !this.#statsSent) return;
      if ('sample' in st) {
        this.stats = st.sample;
        this.history = [...this.history.slice(1 - samples), st.sample];
        this.statsState = null;
      } else {
        this.stats = null;
        this.statsState = st.state;
      }
    } else if (m && this.phase === 'connected' && m.type === 'group') {
      this.#groupMessage(m);
    } else if (m && this.phase === 'connected' && m.type === 'live') {
      if (this.group && m.group === this.group.id && typeof m.on === 'boolean') {
        const reason = typeof m.reason === 'string' && (liveReasons as readonly string[]).includes(m.reason) ? m.reason : '';
        this.group = { ...this.group, live: m.on, liveReason: m.on ? '' : reason };
      }
    } else if (m?.type === 'error' && typeof m.code === 'string' && typeof m.message === 'string') {
      this.#error = { code: m.code.slice(0, 64), message: m.message.slice(0, 512), key: lockedKeyOf(m) };
    }
  }

  /** A join's answer or a removal: only for the group this pane asked to join. */
  #groupMessage(m: Record<string, unknown>) {
    const g = this.group;
    if (!g || typeof m.state !== 'string' || !(groupStates as readonly string[]).includes(m.state)) return;
    if (m.group !== null && m.group !== g.id) return;
    const state = m.state as GroupState['state'];
    const code = typeof m.code === 'string' && (joinCodes as readonly string[]).includes(m.code) ? m.code : '';
    const reason = typeof m.reason === 'string' && (leaveReasons as readonly string[]).includes(m.reason) ? m.reason : '';
    this.group = { ...g, state, live: state === 'joined' && m.live === true, code, reason, liveReason: '' };
    if (state !== 'joined') {
      this.passwordPrompt = false;
      this.#tail = '';
    }
  }

  #watchPrompt(bytes: Uint8Array) {
    this.#tail = (this.#tail + this.#decoder.decode(bytes, { stream: true })).slice(-tailChars);
    const prompt = looksLikePasswordPrompt(this.#tail);
    if (prompt !== this.passwordPrompt) this.passwordPrompt = prompt;
  }

  #closed(e: CloseEvent) {
    const reason = typeof e.reason === 'string' ? e.reason : '';
    const code = this.#error?.code;
    const dropped = ['', 'keepalive', 'error'].includes(reason) && (code === undefined || code === reason);
    this.lost = this.phase === 'connected' && dropped;
    this.unreached = this.phase === 'connecting' && (dropped || code === 'unreachable' || code === 'timeout');
    const own = this.local && this.phase === 'connected' ? localTexts[reason] : undefined;
    this.#end(this.#error ?? { code: reason, message: own ?? endText(reason, this.phase === 'connected') });
  }

  #resolveDetach(ticket: string | null) {
    const done = this.#detached;
    this.#detached = null;
    done?.(ticket);
  }

  #end(ended: Ended) {
    if (this.phase === 'closed') return;
    this.#resolveDetach(null);
    this.phase = 'closed';
    this.ended = ended;
    if (this.group) this.group = { ...this.group, state: 'left', live: false, reason: 'ended' };
    this.passwordPrompt = false;
    this.#tail = '';
    if (this.#socket) {
      this.#socket.onmessage = null;
      this.#socket.onclose = null;
    }
  }

  /** Telnet, serial and local sockets take no stats, group, live or detach messages. */
  get #plain(): boolean {
    return this.telnet || this.serial || this.local;
  }

  /** Turns password prompt detection on or off for a local terminal in a broadcast group. */
  watchPrompts(on: boolean) {
    this.#watching = on && this.local;
    if (!on) {
      this.passwordPrompt = false;
      this.#tail = '';
    }
  }

  #send(data: Uint8Array<ArrayBuffer> | string) {
    if (this.phase === 'connected' && this.#socket?.readyState === WebSocket.OPEN) this.#socket.send(data);
  }

  /** Keyboard, paste and mouse input from xterm, in chunks. */
  input(data: string | Uint8Array<ArrayBuffer>) {
    for (const c of chunks(data)) this.#send(c);
  }

  /** Live MultiExec: keystrokes another member pane received, as mirror frames. */
  mirror(data: string | Uint8Array<ArrayBuffer>) {
    if (this.group?.state !== 'joined' || !this.group.live) return;
    for (const c of chunks(data, frameMirror)) this.#send(c);
  }

  /**
   * Joins the MultiExec group id over this terminal's own socket (T9.4).
   * confirmProd is the typed "prod", for a prod host. The server answers
   * joined or refused.
   */
  joinGroup(id: string, confirmProd: boolean) {
    if (this.#plain || !isGroupId(id) || this.phase !== 'connected') return;
    this.group = { id, state: 'pending', live: false, code: '', reason: '', liveReason: '' };
    this.#send(JSON.stringify(confirmProd ? { type: 'group', group: id, confirm: 'prod' } : { type: 'group', group: id }));
  }

  /** Leaves the group, if in one. */
  leaveGroup() {
    if (!this.group) return;
    this.group = null;
    this.passwordPrompt = false;
    this.#tail = '';
    this.#send('{"type":"group","group":null}');
  }

  /** Turns the group's live mode on or off; the server tells every member. */
  setLive(on: boolean) {
    if (!this.#plain && this.group?.state === 'joined') this.#send(JSON.stringify({ type: 'live', on }));
  }

  resize(cols: number, rows: number) {
    if (cols >= 1 && cols <= 500 && rows >= 1 && rows <= 200) this.#send(JSON.stringify({ type: 'resize', cols, rows }));
  }

  /**
   * Reports that the user did something (a key, a paste, the mouse), at
   * most once per activeEveryMs. Only user events call this, never input:
   * xterm answers the remote's queries by itself (T4).
   */
  active() {
    if (this.phase !== 'connected') return;
    const now = this.#now();
    if (now - this.#lastActive < activeEveryMs) return;
    this.#lastActive = now;
    this.#send('{"type":"active"}');
  }

  /**
   * Turns host statistics on or off for this terminal (T9.1): on while its
   * pane is focused, the bar on and the page visible. The server decides
   * whether anything runs (host_stats); only the change is sent.
   */
  setStats(on: boolean) {
    this.#statsWanted = on;
    this.#syncStats();
  }

  #syncStats() {
    const on = this.#statsWanted;
    if (this.#plain || on === this.#statsSent || this.phase !== 'connected' || this.#socket?.readyState !== WebSocket.OPEN) return;
    this.#statsSent = on;
    // A state that only lasts until the bar is on again is cleared; the
    // server answers again.
    if (on && this.statsState && !finalStates.includes(this.statsState)) this.statsState = null;
    this.#send(JSON.stringify({ type: 'stats', on }));
  }

  /**
   * Gives the terminal up to another window (T9.2a): the server stops
   * reading it and answers with a single-use reattach ticket, which this
   * resolves with (null when the terminal is not connected or closes
   * first). From here on nothing is sent: the server would close the
   * socket. The socket stays open until the new window attaches (closed
   * as moved) or the server's deadline ends the terminal.
   */
  detach(): Promise<string | null> {
    if (this.#plain || this.phase !== 'connected' || this.#socket?.readyState !== WebSocket.OPEN) return Promise.resolve(null);
    this.phase = 'moving';
    // A group lives in one window: the server takes the terminal out of it.
    if (this.group) this.group = { ...this.group, state: 'left', live: false, reason: 'moved' };
    // The server turns statistics off at a detach.
    this.#statsSent = false;
    this.stats = null;
    this.statsState = null;
    this.#socket.send('{"type":"detach"}');
    return new Promise((resolve) => (this.#detached = resolve));
  }

  /** A serial terminal's confirmed BREAK (the pane asked first); only while connected. */
  sendBreak() {
    if (this.serial) this.#send('{"type":"break","confirmed":true}');
  }

  /** Changes a serial terminal's line settings live; anything off the fixed lists is not sent. */
  applySettings(settings: SerialSettings) {
    const checked = settingsOf(settings);
    if (!this.serial || !checked || this.phase !== 'connected') return;
    this.#send(JSON.stringify({ type: 'settings', settings: checked }));
    this.settings = checked;
  }

  /** Closes the socket; the server ends the SSH chain as client_closed. */
  close(ended: Ended = { code: 'client_closed', message: endTexts.client_closed }) {
    const s = this.#socket;
    this.#end(ended);
    if (s && s.readyState !== WebSocket.CLOSED && s.readyState !== WebSocket.CLOSING) s.close(1000);
  }
}
