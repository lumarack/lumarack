// One VNC screen's WebSocket (R0.11): the server first says it is connected
// and by which path, then both sides speak RFB in binary frames, which only
// the viewer reads. The page's one text message is {"type":"active"}. Server
// texts are shown as text; the password and the clipboard are never stored.
import { lockedKeyOf, type LockedKey } from '../api';
import { activeEveryMs } from '../terminal/session.svelte';
import { createViewer, unsupportedViewerText, type Channel, type RfbClass, type Viewer } from './rfb';

/** The server's limit of one message of the viewer. */
export const maxClientMessage = 256 << 10;

export type VncPath = 'direct' | 'jump' | 'ssh';
export type VncPhase = 'connecting' | 'connected' | 'closed';

export interface VncEnded {
  code: string;
  message: string;
  /** The key whose passphrase is asked for (key_locked). */
  key?: LockedKey;
}

const endTexts: Record<string, string> = {
  client_closed: 'The screen was closed.',
  remote_exit: 'The VNC server closed the connection.',
  session_ended: 'Your session ended. Log in again to reconnect.',
  access_revoked: 'You no longer have access to this screen, or its endpoint changed.',
  sealed: 'The vault was sealed.',
  expired: 'The screen was closed after 30 minutes without traffic.',
  keepalive: 'The connection to the server stopped answering.',
  shutdown: 'The server is shutting down.',
  pin_revoked: 'Closed: the address or the confirmed host key of this host, or of a jump host, changed. Check the host key, then reconnect.',
  error: 'The connection was lost or the server failed. If it happens again, check the server log.',
  locked: 'The app was locked.',
  quit: 'The app was closed.',
};
const lostText = 'The connection to the server was lost.';
const failedText = 'The screen could not connect to the server.';

/** noVNC's socket: what the viewer writes goes to the WebSocket, in pieces the server takes. */
class SocketChannel implements Channel {
  binaryType = 'arraybuffer';
  protocol = '';
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: ArrayBuffer }) => void) | null = null;
  onerror: (() => void) | null = null;
  onclose: ((e: CloseEvent) => void) | null = null;
  /** The viewer has answered the server's version, so text messages may follow. */
  answered = false;
  #socket: WebSocket;

  constructor(socket: WebSocket) {
    this.#socket = socket;
  }

  get readyState() {
    return this.#socket.readyState;
  }

  send(data: Uint8Array<ArrayBuffer>) {
    if (this.#socket.readyState !== WebSocket.OPEN) return;
    this.answered = true;
    for (let i = 0; i < data.length; i += maxClientMessage) this.#socket.send(data.slice(i, i + maxClientMessage));
  }

  close() {
    if (this.#socket.readyState !== WebSocket.CLOSED && this.#socket.readyState !== WebSocket.CLOSING) this.#socket.close(1000);
  }
}

export class VncSession {
  phase = $state<VncPhase>('connecting');
  ended = $state<VncEnded | null>(null);
  path = $state<VncPath | null>(null);
  encrypted = $state(false);
  /** The desktop's name as the server says it, cleaned and cut. */
  name = $state('');
  /** What the server asks for before it goes on: 'password', 'username'. */
  asks = $state.raw<string[] | null>(null);
  /** The server's last clipboard text, while the clipboard is on. */
  clipboardText = $state('');
  notice = $state('');

  #socket: WebSocket | null;
  #channel: SocketChannel | null = null;
  #viewer: Viewer | null = null;
  #error: VncEnded | null = null;
  #lastActive = -Infinity;
  #now: () => number;
  #fit = true;
  #viewOnly = false;

  /** socket is null when there is no session to open it with. */
  constructor(socket: WebSocket | null, target: HTMLElement, RFB: RfbClass, now: () => number = () => Date.now()) {
    this.#socket = socket;
    this.#now = now;
    if (!socket) {
      this.#end({ code: 'session_ended', message: endTexts.session_ended });
      return;
    }
    socket.onmessage = (e) => this.#message(e, target, RFB);
    socket.onclose = (e) => this.#closed(e);
  }

  #message(e: MessageEvent, target: HTMLElement, RFB: RfbClass) {
    if (Object.prototype.toString.call(e.data) === '[object ArrayBuffer]') {
      this.#viewer?.receive(e.data as ArrayBuffer);
      return;
    }
    if (typeof e.data !== 'string' || e.data.length > 1024) return;
    let m: Record<string, unknown>;
    try {
      m = JSON.parse(e.data) as Record<string, unknown>;
    } catch {
      return;
    }
    if (m?.type === 'connected' && !this.#viewer && this.phase === 'connecting') {
      if (m.path !== 'direct' && m.path !== 'jump' && m.path !== 'ssh') return;
      this.path = m.path;
      this.encrypted = m.encrypted === true;
      this.#start(target, RFB);
    } else if (m?.type === 'error' && typeof m.code === 'string' && typeof m.message === 'string') {
      this.#error = { code: m.code.slice(0, 64), message: m.message.slice(0, 512), key: lockedKeyOf(m) };
    }
  }

  #start(target: HTMLElement, RFB: RfbClass) {
    const channel = new SocketChannel(this.#socket!);
    try {
      this.#viewer = createViewer(RFB, target, channel, {
        connected: () => {
          this.asks = null;
          this.phase = 'connected';
        },
        disconnected: () => this.#stop({ code: this.#error?.code ?? 'viewer', message: this.#error?.message ?? 'The VNC connection ended.' }),
        credentials: (types) => {
          if (types.length === 0 || types.some((t) => t !== 'password' && t !== 'username')) {
            this.#stop({ code: 'unsupported', message: 'This server asks for a kind of login Lumarack does not support.' });
          } else this.asks = types;
        },
        securityFailed: (reason) => {
          this.#error ??= { code: 'security', message: reason ? `The VNC server refused the login: ${reason}` : 'The VNC server refused the login.' };
        },
        name: (n) => (this.name = n),
        clipboard: (t) => (this.clipboardText = t),
        clipboardTooLarge: () => (this.notice = 'Clipboard text over 64 KiB was not taken.'),
        refused: (message) => this.#stop({ code: 'refused', message }),
      });
    } catch {
      this.#stop({ code: 'viewer', message: unsupportedViewerText });
      return;
    }
    this.#channel = channel;
    this.#viewer.fit(this.#fit);
    this.#viewer.viewOnly(this.#viewOnly);
  }

  #closed(e: CloseEvent) {
    const reason = typeof e.reason === 'string' ? e.reason : '';
    const message = endTexts[reason] ?? (this.phase === 'connected' ? lostText : failedText);
    // The viewer first hears that its socket went, so it cleans up.
    this.#channel?.onclose?.(e);
    this.#end(this.#error ?? { code: reason, message });
  }

  #end(ended: VncEnded) {
    if (this.phase === 'closed') return;
    this.phase = 'closed';
    this.ended = ended;
    this.asks = null;
    this.clipboardText = '';
    this.#viewer?.dispose();
    this.#viewer = null;
    if (this.#socket) {
      this.#socket.onmessage = null;
      this.#socket.onclose = null;
    }
  }

  /** The page ends the connection and says why. */
  #stop(ended: VncEnded) {
    const s = this.#socket;
    this.#end(ended);
    if (s && s.readyState !== WebSocket.CLOSED && s.readyState !== WebSocket.CLOSING) s.close(1000);
  }

  /** The user did something (a key, the mouse): told to the server at most once per activeEveryMs. */
  active() {
    if (this.phase === 'closed' || !this.#channel?.answered || this.#socket?.readyState !== WebSocket.OPEN) return;
    const now = this.#now();
    if (now - this.#lastActive < activeEveryMs) return;
    this.#lastActive = now;
    this.#socket.send('{"type":"active"}');
  }

  /** The answer goes to the viewer only; nothing of it is kept here. */
  login(username: string, password: string) {
    const asks = this.asks;
    if (!asks) return;
    this.asks = null;
    this.#viewer?.sendCredentials(asks.includes('username') ? { username, password } : { password });
  }

  setFit(on: boolean) {
    this.#fit = on;
    this.#viewer?.fit(on);
  }

  setViewOnly(on: boolean) {
    this.#viewOnly = on;
    this.#viewer?.viewOnly(on);
  }

  setClipboard(on: boolean) {
    this.#viewer?.clipboard(on);
    if (!on) this.clipboardText = '';
    this.notice = '';
  }

  sendClipboard(text: string): boolean {
    const sent = this.#viewer?.sendClipboard(text) ?? false;
    this.notice = sent ? 'Sent to the remote clipboard.' : 'Nothing was sent: the text is over 64 KiB, or the screen is not connected.';
    return sent;
  }

  ctrlAltDel() {
    this.#viewer?.ctrlAltDel();
  }

  focus() {
    this.#viewer?.focus();
  }

  releaseKeys() {
    this.#viewer?.releaseKeys();
  }

  close() {
    this.#stop({ code: 'client_closed', message: endTexts.client_closed });
  }
}
