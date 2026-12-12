// A fake WebSocket that records what the page sends and lets a test play
// the server's side.
import { vi } from 'vitest';

export class FakeSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  static all: FakeSocket[] = [];

  url: string;
  protocols: string[];
  readyState = FakeSocket.OPEN;
  binaryType = 'blob';
  sent: (string | Uint8Array)[] = [];
  closedWith: number | undefined;
  onmessage: ((e: MessageEvent) => void) | null = null;
  onclose: ((e: CloseEvent) => void) | null = null;

  constructor(url: string | URL, protocols: string[] = []) {
    this.url = String(url);
    this.protocols = protocols;
    FakeSocket.all.push(this);
  }

  send(data: string | Uint8Array) {
    this.sent.push(data);
  }

  close(code?: number) {
    this.closedWith = code;
    this.readyState = FakeSocket.CLOSED;
  }

  /** A message from the server: text is a control message, bytes are output. */
  receive(data: string | Uint8Array) {
    const payload = typeof data === 'string' ? data : data.slice().buffer;
    this.onmessage?.({ data: payload } as MessageEvent);
  }

  /** The server closes the socket. */
  end(code: number, reason = '') {
    this.readyState = FakeSocket.CLOSED;
    this.onclose?.({ code, reason } as CloseEvent);
  }

  /** Control messages sent, parsed. */
  controls(): Record<string, unknown>[] {
    return this.sent.filter((d): d is string => typeof d === 'string').map((d) => JSON.parse(d));
  }

  /** Typed input sent (frames tagged 0x00, T9.4), decoded. */
  input(): string {
    return this.#frames(0x00);
  }

  /** Mirror frames sent (tagged 0x01, live MultiExec), decoded. */
  mirrored(): string {
    return this.#frames(0x01);
  }

  #frames(tag: number): string {
    const dec = new TextDecoder();
    const bins = this.sent.filter((d): d is Uint8Array => typeof d !== 'string');
    if (bins.some((d) => d.length === 0 || d[0] > 0x01)) throw new Error('an input frame without a valid tag');
    return bins
      .filter((d) => d[0] === tag)
      .map((d) => dec.decode(d.subarray(1)))
      .join('');
  }
}

export function stubSockets() {
  FakeSocket.all = [];
  vi.stubGlobal('WebSocket', FakeSocket);
  return FakeSocket.all;
}
