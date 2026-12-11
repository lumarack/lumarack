// One terminal's WebSocket (T3.2a protocol): binary frames carry input and
// output, text frames carry JSON control messages. Output goes only to the
// caller's write (xterm), never into state, a store or a log; error and
// close texts are constants from the server or from this file, shown as text.

/** Below the server's 64 KiB message limit. */
export const chunkBytes = 32 << 10;
/** Activity is reported at most this often; the server checks every 15 s. */
export const activeEveryMs = 15_000;

import { finalStates, statsOf, type HostStats, type StatsState } from './stats';

export type Phase = 'connecting' | 'connected' | 'closed';

/** Why a terminal closed: a constant text and, for host keys, the code. */
export interface Ended {
  code: string;
  message: string;
}

/** Codes whose message points at the host key section of the detail panel. */
export const hostKeyCodes = ['host_key_unconfirmed', 'host_key_changed', 'host_key_type'];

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
  pin_revoked: 'The host key pin was reset or removed.',
  error: 'Something went wrong on the server. Check the server log.',
  recording_failed: 'The terminal had to be recorded and its recording stopped (a limit or disk space). It was closed.',
  recording_unavailable: 'This terminal must be recorded, but recording is unavailable. Ask an admin.',
  detach_expired: 'The terminal was not moved to another window in time and was closed.',
  moved: 'The terminal moved to another window.',
};

const lostText = 'The connection to the server was lost.';
const failedText = 'The terminal could not connect to the server.';

/** Text for a close without an error message; unknown reasons are not shown. */
export function endText(reason: string, connected: boolean): string {
  return endTexts[reason] ?? (connected ? lostText : failedText);
}

/** Splits input into messages of at most chunkBytes of UTF-8. */
export function chunks(data: string | Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer>[] {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
  const out: Uint8Array<ArrayBuffer>[] = [];
  for (let i = 0; i < bytes.length; i += chunkBytes) out.push(bytes.subarray(i, i + chunkBytes));
  return out;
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
  /** Why there is no sample, if the server said. */
  statsState = $state<StatsState | null>(null);

  #socket: WebSocket | null;
  #write: (data: Uint8Array) => void;
  #error: Ended | null = null;
  #lastActive = -Infinity;
  #now: () => number;
  /** Whether the bar wants statistics, and what the server was last told. */
  #statsWanted = false;
  #statsSent = false;

  /** socket is null when there is no session to open it with. */
  constructor(socket: WebSocket | null, write: (data: Uint8Array) => void, now: () => number = () => Date.now()) {
    this.#socket = socket;
    this.#write = write;
    this.#now = now;
    if (!socket) {
      this.#end({ code: 'session_ended', message: endTexts.session_ended });
      return;
    }
    socket.onmessage = (e) => this.#message(e);
    socket.onclose = (e) => this.#closed(e);
  }

  #message(e: MessageEvent) {
    if (Object.prototype.toString.call(e.data) === '[object ArrayBuffer]') {
      // Output only after the server said the shell is open.
      if (this.phase === 'connected') this.#write(new Uint8Array(e.data));
      return;
    }
    if (typeof e.data !== 'string') return;
    const m = parse(e.data);
    if (m?.type === 'connected' && this.phase === 'connecting') {
      this.recording = m.recording === true;
      this.phase = 'connected';
      this.#syncStats();
    } else if (m && this.phase === 'connected' && m.type === 'stats') {
      const st = statsOf(m);
      if (!st || !this.#statsSent) return;
      if ('sample' in st) {
        this.stats = st.sample;
        this.statsState = null;
      } else {
        this.stats = null;
        this.statsState = st.state;
      }
    } else if (m?.type === 'error' && typeof m.code === 'string' && typeof m.message === 'string') {
      this.#error = { code: m.code.slice(0, 64), message: m.message.slice(0, 512) };
    }
  }

  #closed(e: CloseEvent) {
    const reason = typeof e.reason === 'string' ? e.reason : '';
    this.#end(this.#error ?? { code: reason, message: endText(reason, this.phase === 'connected') });
  }

  #end(ended: Ended) {
    if (this.phase === 'closed') return;
    this.phase = 'closed';
    this.ended = ended;
    if (this.#socket) {
      this.#socket.onmessage = null;
      this.#socket.onclose = null;
    }
  }

  #send(data: Uint8Array<ArrayBuffer> | string) {
    if (this.phase === 'connected' && this.#socket?.readyState === WebSocket.OPEN) this.#socket.send(data);
  }

  /** Keyboard, paste and mouse input from xterm, in chunks. */
  input(data: string | Uint8Array<ArrayBuffer>) {
    for (const c of chunks(data)) this.#send(c);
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
    if (on === this.#statsSent || this.phase !== 'connected' || this.#socket?.readyState !== WebSocket.OPEN) return;
    this.#statsSent = on;
    // A state that only lasts until the bar is on again is cleared; the
    // server answers again.
    if (on && this.statsState && !finalStates.includes(this.statsState)) this.statsState = null;
    this.#send(JSON.stringify({ type: 'stats', on }));
  }

  /** Closes the socket; the server ends the SSH chain as client_closed. */
  close(ended: Ended = { code: 'client_closed', message: endTexts.client_closed }) {
    const s = this.#socket;
    this.#end(ended);
    if (s && s.readyState !== WebSocket.CLOSED && s.readyState !== WebSocket.CLOSING) s.close(1000);
  }
}
