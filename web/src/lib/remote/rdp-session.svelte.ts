// One Remote Desktop inside Lumarack (R0.19D): the pane's WebSocket carries
// the viewer's bytes in binary frames and Lumarack's own words in text, as a
// VNC screen's does. The login goes to the viewer only; nothing is stored.
import { lockedKeyOf, type LockedKey } from '../api';
import { activeEveryMs } from '../terminal/session.svelte';
import { RdpChannel } from './rdp-channel';
import { rdpError, RdpError, RdpViewer, type RdpLogin, type RdpModule, type ScreenSize } from './rdp';
import type { VncPath } from './vnc-session.svelte';

export interface RdpEnded {
  code: string;
  message: string;
  key?: LockedKey;
}

const endTexts: Record<string, string> = {
  client_closed: 'The screen was closed.',
  remote_exit: 'The server closed the connection.',
  session_ended: 'Your session ended. Log in again to reconnect.',
  access_revoked: 'You no longer have access to this screen, or its endpoint changed.',
  sealed: 'The vault was sealed.',
  expired: 'The screen was closed after 30 minutes without traffic.',
  keepalive: 'The connection to Lumarack stopped answering.',
  shutdown: 'Lumarack is shutting down.',
  pin_revoked: 'Closed: the confirmed certificate of this server, or the confirmed host key of a host in front of it, is no longer the same.',
  error: 'The connection was lost or Lumarack failed. If it happens again, check the log.',
  locked: 'The app was locked.',
  quit: 'The app was closed.',
};
const lostText = 'The connection to Lumarack was lost.';
/** How long the viewer may take to say more than that the connection is gone. */
const lastWordsMs = 500;

export interface RdpScreen {
  canvas: HTMLCanvasElement;
  pointer: HTMLCanvasElement;
  size: ScreenSize;
  clipboard: boolean;
}

export class RdpSession {
  phase = $state<'connecting' | 'connected' | 'closed'>('connecting');
  ended = $state<RdpEnded | null>(null);
  path = $state<VncPath | null>(null);
  clipboardText = $state('');
  notice = $state('');

  #socket: WebSocket | null;
  #channel: RdpChannel | null = null;
  #viewer: RdpViewer | null = null;
  #error: RdpEnded | null = null;
  #lastActive = -Infinity;
  #now: () => number;

  /** socket is null when there is no session to open it with. */
  constructor(socket: WebSocket | null, m: RdpModule, login: RdpLogin, screen: RdpScreen, now: () => number = () => Date.now()) {
    this.#socket = socket;
    this.#now = now;
    if (!socket) {
      login.password = '';
      this.#end({ code: 'session_ended', message: endTexts.session_ended });
      return;
    }
    const channel = new RdpChannel(socket);
    this.#channel = channel;
    socket.onmessage = (e) => this.#message(e);
    socket.onclose = (e) => this.#closed(typeof e.reason === 'string' ? e.reason : '');
    void this.#run(m, login, screen, channel);
  }

  async #run(m: RdpModule, login: RdpLogin, screen: RdpScreen, channel: RdpChannel) {
    try {
      const viewer = await RdpViewer.connect(m, {
        ...screen,
        url: channel.url,
        login,
        hooks: {
          clipboard: (t) => (this.clipboardText = t),
          clipboardTooLarge: () => (this.notice = 'Clipboard text over 64 KiB was not taken.'),
        },
      });
      // Closed while it was logging in.
      if (this.phase === 'closed') return viewer.dispose();
      this.#viewer = viewer;
      this.phase = 'connected';
      const reason = await viewer.ended;
      this.#stop({ code: 'ended', message: reason ? `The session ended: ${reason}` : 'The session ended.' });
    } catch (e) {
      const error = e instanceof RdpError ? e : new RdpError('The Remote Desktop viewer failed.', false, false);
      // A lost connection is better explained by the server's reason, which may be on its way.
      if (!error.known && !this.#error) await new Promise((r) => setTimeout(r, lastWordsMs));
      this.#stop(this.#error ?? { code: error.refused ? 'login_refused' : 'viewer', message: error.message });
    }
  }

  #message(e: MessageEvent) {
    if (Object.prototype.toString.call(e.data) === '[object ArrayBuffer]') {
      this.#channel?.receive(e.data as ArrayBuffer);
      return;
    }
    if (typeof e.data !== 'string' || e.data.length > 1024) return;
    let m: Record<string, unknown>;
    try {
      m = JSON.parse(e.data) as Record<string, unknown>;
    } catch {
      return;
    }
    if (m?.type === 'connected') {
      if (m.path === 'direct' || m.path === 'jump' || m.path === 'ssh') this.path = m.path;
    } else if (m?.type === 'error' && typeof m.code === 'string' && typeof m.message === 'string') {
      this.#error = { code: m.code.slice(0, 64), message: m.message.slice(0, 512), key: lockedKeyOf(m) };
    }
  }

  #closed(reason: string) {
    // The viewer hears it too: it may know more, such as a refused login.
    this.#channel?.ended();
    if (this.#error || (reason && reason !== 'remote_exit')) {
      this.#end(this.#error ?? { code: reason, message: endTexts[reason] ?? lostText });
      return;
    }
    // Not lost when the viewer itself gave up.
    const message = endTexts[reason] ?? (this.#channel?.left ? rdpError(null).message : lostText);
    setTimeout(() => this.#end({ code: reason, message }), lastWordsMs - 50);
  }

  #end(ended: RdpEnded) {
    if (this.phase === 'closed') return;
    this.phase = 'closed';
    this.ended = ended;
    this.clipboardText = '';
    this.#viewer?.dispose();
    this.#viewer = null;
    if (this.#socket) {
      this.#socket.onmessage = null;
      this.#socket.onclose = null;
    }
  }

  #stop(ended: RdpEnded) {
    this.#end(ended);
    this.#channel?.close();
    this.#channel?.ended();
  }

  /** The user did something: told to the server at most once per activeEveryMs. */
  active() {
    if (this.phase !== 'connected' || !this.#channel?.answered || this.#socket?.readyState !== WebSocket.OPEN) return;
    const now = this.#now();
    if (now - this.#lastActive < activeEveryMs) return;
    this.#lastActive = now;
    this.#socket.send('{"type":"active"}');
  }

  /** The viewer, while connected: keys and the pointer go straight to it. */
  get viewer() {
    return this.#viewer;
  }

  sendClipboard(text: string): boolean {
    const sent = this.#viewer?.sendClipboard(text) ?? false;
    this.notice = sent ? 'It is on the server’s clipboard: paste it there with Ctrl+V.' : 'Nothing was sent: the text is over 64 KiB, or the screen is not connected.';
    return sent;
  }

  close() {
    this.#stop({ code: 'client_closed', message: endTexts.client_closed });
  }
}
