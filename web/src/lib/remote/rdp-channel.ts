// The one connection the Remote Desktop viewer can open (R0.19D, T229). The
// viewer asks for a socket by address; rdp-plugin.ts sends that here, and it
// gets the channel a pane made for it, once, or nothing. No address it names
// is ever connected to.

/** The server's limit of one message of the viewer. */
export const maxClientMessage = 1 << 20;

const waiting = new Map<string, RdpChannel>();
let next = 0;

/** What the viewer takes for its WebSocket. The pane reads the real one and passes on what is the viewer's. */
export class RdpChannel extends EventTarget {
  readonly url = `wss://viewer.invalid/${++next}`;
  readonly protocol = '';
  binaryType = 'arraybuffer';
  /** The viewer's first message is out; the server reads no text before it. */
  answered = false;
  /** The viewer closed it by itself. */
  left = false;
  #socket: WebSocket;
  #gone = false;

  constructor(socket: WebSocket) {
    super();
    this.#socket = socket;
    waiting.set(this.url, this);
  }

  /** The viewer took it: it hears of the opening as of a real socket's. */
  taken() {
    const open = () => !this.#gone && this.dispatchEvent(new Event('open'));
    if (this.#socket.readyState === WebSocket.CONNECTING) this.#socket.addEventListener('open', open, { once: true });
    else if (this.#socket.readyState === WebSocket.OPEN) setTimeout(open);
  }

  get readyState() {
    return this.#gone ? WebSocket.CLOSED : this.#socket.readyState;
  }

  /** The viewer wraps its bytes in a Blob, which is a copy of them. Text is not its to send. */
  send(data: Blob | ArrayBuffer | Uint8Array | string) {
    if (typeof data === 'string' || this.readyState !== WebSocket.OPEN) return;
    this.answered = true;
    const bytes = data instanceof Blob ? data : new Blob([data as BlobPart]);
    for (let i = 0; i < bytes.size; i += maxClientMessage) this.#socket.send(bytes.slice(i, i + maxClientMessage));
  }

  close() {
    this.left = true;
    waiting.delete(this.url);
    if (this.#socket.readyState !== WebSocket.CLOSED && this.#socket.readyState !== WebSocket.CLOSING) this.#socket.close(1000);
  }

  receive(data: ArrayBuffer) {
    if (!this.#gone) this.dispatchEvent(new MessageEvent('message', { data }));
  }

  /** The connection is over: told once. */
  ended() {
    if (this.#gone) return;
    this.#gone = true;
    waiting.delete(this.url);
    this.dispatchEvent(new CloseEvent('close', { code: 1000, wasClean: true }));
  }
}

/** Called by the viewer in place of new WebSocket(url). */
export function openRdpSocket(url: string): RdpChannel {
  const channel = waiting.get(url);
  if (!channel) throw new Error('no such connection');
  waiting.delete(url);
  channel.taken();
  return channel;
}
