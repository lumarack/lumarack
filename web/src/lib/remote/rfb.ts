// The one place that touches noVNC (R0.11, T120). noVNC is loaded only when
// a VNC screen opens. A VNC server is hostile input, so this replaces or
// wraps private parts of the pinned version:
//
// - images are decoded with createImageBitmap, never as a data: URL, and only
//   when their own header says the size of the rectangle;
// - the server's cursor shape is never used (it would be a data: URL);
// - a screen larger than maxFramebuffer is refused before the canvas grows;
// - a rectangle outside the screen, or more queued pixels than a few screens,
//   is refused before anything is decoded;
// - clipboard text is dropped while the clipboard is off, and bounded. The
//   compressed (extended) clipboard is never used: its size is whatever the
//   server's stream inflates to.
//
// The private names are checked when a screen opens (rfb.test.ts checks them
// against the installed package): if one is missing, nothing connects.

/** The largest screen width or height. */
export const maxFramebuffer = 8192;
/** Clipboard text in either direction, in UTF-8 bytes. */
export const maxClipboardBytes = 64 << 10;
/** A clipboard message larger than this ends the connection instead of being read past. */
const maxSkippedBytes = 16 << 20;
export const maxNameLength = 128;

export const tooLargeText = `The server's screen is larger than ${maxFramebuffer} × ${maxFramebuffer}, so the connection was closed.`;
export const badImageText = 'The server sent an image that could not be drawn, so the connection was closed.';
export const badDataText = 'The server sent data that could not be read, so the connection was closed.';
export const unsupportedViewerText = 'The VNC viewer of this build cannot be used safely. Nothing was connected.';

export interface ViewerHooks {
  connected(): void;
  /** noVNC ended the connection itself (clean is false after a protocol error). */
  disconnected(clean: boolean): void;
  credentials(types: string[]): void;
  securityFailed(reason: string): void;
  name(name: string): void;
  /** Server clipboard text, only while the clipboard is on. */
  clipboard(text: string): void;
  clipboardTooLarge(): void;
  /** This wrapper ends the connection; the message says why. */
  refused(message: string): void;
}

export interface Viewer {
  /** Hands the viewer a binary message of the server. */
  receive(data: ArrayBuffer): void;
  fit(on: boolean): void;
  viewOnly(on: boolean): void;
  clipboard(on: boolean): void;
  /** False when the clipboard is off or the text too large. */
  sendClipboard(text: string): boolean;
  sendCredentials(c: { username?: string; password?: string }): void;
  ctrlAltDel(): void;
  focus(): void;
  /** Lets go of every key held on the remote screen. */
  releaseKeys(): void;
  dispose(): void;
}

/** What noVNC takes as a socket. */
export interface Channel {
  onmessage: ((e: { data: ArrayBuffer }) => void) | null;
}

interface Sock {
  rQwait(msg: string, num: number, goback?: number): boolean;
  rQpeekBytes(len: number): Uint8Array;
  rQskipBytes(n: number): void;
}

/** The parts of an RFB instance used here; the underscored ones are private to noVNC 1.7.0. */
export interface RfbInstance extends EventTarget {
  scaleViewport: boolean;
  viewOnly: boolean;
  background: string;
  focus(options?: FocusOptions): void;
  disconnect(): void;
  sendCtrlAltDel(): void;
  sendCredentials(c: object): void;
  clipboardPasteFrom(text: string): void;
  _display: {
    imageRect: (x: number, y: number, width: number, height: number, mime: string, arr: Uint8Array) => void;
    videoFrame: (x: number, y: number, width: number, height: number, frame: unknown) => void;
    _renderQ: unknown[];
  };
  _cursor: { change: (...args: unknown[]) => void };
  _canvas: HTMLCanvasElement;
  _keyboard: { _allKeysUp: () => void };
  _sock: Sock;
  _resize: (width: number, height: number) => void;
  _handleServerCutText: () => boolean;
  _clipboardText: string | null;
  _handleDataRect: () => boolean;
  _FBU: { x: number; y: number; width: number; height: number };
  _fbWidth: number;
  _fbHeight: number;
}

export type RfbClass = new (target: HTMLElement, channel: Channel, options?: object) => RfbInstance;

/** Loads noVNC, on the first VNC screen only. */
export async function loadRFB(): Promise<RfbClass> {
  return (await import('@novnc/novnc')).default as RfbClass;
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object';
const has = (v: unknown, ...names: string[]) => isObj(v) && names.every((n) => typeof v[n] === 'function');

/** The names of the private members that rfb is missing; none for noVNC 1.7.0. */
export function missingMembers(rfb: unknown): string[] {
  if (!isObj(rfb)) return ['RFB'];
  const out: string[] = [];
  if (!has(rfb, '_resize', '_handleServerCutText')) out.push('_resize/_handleServerCutText');
  if (!has(rfb._display, 'imageRect', 'videoFrame') || !Array.isArray((rfb._display as Record<string, unknown>)._renderQ)) out.push('_display');
  if (!has(rfb, '_handleDataRect') || !isObj(rfb._FBU) || !('_fbWidth' in rfb) || !('_fbHeight' in rfb)) out.push('_handleDataRect/_FBU');
  if (!has(rfb._cursor, 'change')) out.push('_cursor');
  if (!has(rfb._keyboard, '_allKeysUp')) out.push('_keyboard');
  if (!has(rfb._sock, 'rQwait', 'rQpeekBytes', 'rQskipBytes')) out.push('_sock');
  if (!(rfb._canvas instanceof HTMLCanvasElement)) out.push('_canvas');
  if (!('_clipboardText' in rfb)) out.push('_clipboardText');
  return out;
}

/** The width and height an image's own header declares; null when it has none. */
export function imageSize(mime: string, b: Uint8Array): { width: number; height: number } | null {
  if (mime === 'image/png') {
    // Signature, then IHDR: width and height, big endian, at 16 and 20.
    if (b.length < 24 || b[0] !== 0x89 || b[1] !== 0x50 || b[12] !== 0x49 || b[15] !== 0x52) return null;
    const u32 = (i: number) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
    return { width: u32(16), height: u32(20) };
  }
  if (mime !== 'image/jpeg' || b[0] !== 0xff || b[1] !== 0xd8) return null;
  let i = 2;
  while (i + 9 < b.length) {
    if (b[i] !== 0xff) return null;
    const marker = b[i + 1];
    if (marker === 0xff) {
      i++;
      continue;
    }
    // Start of frame, all kinds (not DHT, JPG or DAC).
    if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
      return { height: (b[i + 5] << 8) | b[i + 6], width: (b[i + 7] << 8) | b[i + 8] };
    }
    const length = (b[i + 2] << 8) | b[i + 3];
    if (length < 2) return null;
    i += 2 + length;
  }
  return null;
}

const utf8Length = (s: string) => new TextEncoder().encode(s).length;
/** Server text as plain, bounded text without control or formatting characters. */
export const cleanText = (v: unknown, max: number) =>
  typeof v === 'string' ? v.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ' ').slice(0, max) : '';

/** The pseudo-encoding of the extended clipboard. */
const extendedClipboard = 0xc0a1e5ce;
/** How many screens of pixels may wait to be drawn. */
const queuedScreens = 4;

interface Messages {
  clientEncodings: ((sock: unknown, encodings: number[]) => void) & { noExtendedClipboard?: boolean };
}

/** Keeps noVNC from offering the extended clipboard. */
function withoutExtendedClipboard(RFB: RfbClass): boolean {
  const messages = (RFB as unknown as { messages?: Messages }).messages;
  const send = messages?.clientEncodings;
  if (!messages || typeof send !== 'function') return false;
  if (!send.noExtendedClipboard) {
    const filtered: Messages['clientEncodings'] = (sock, encodings) =>
      send.call(messages, sock, encodings.filter((e) => e >>> 0 !== extendedClipboard));
    filtered.noExtendedClipboard = true;
    messages.clientEncodings = filtered;
  }
  return true;
}

/**
 * A viewer in target, speaking RFB over channel. Throws, with nothing
 * connected, when noVNC is not the version this was written for.
 */
export function createViewer(RFB: RfbClass, target: HTMLElement, channel: Channel, hooks: ViewerHooks): Viewer {
  const rfb = new RFB(target, channel, { shared: true });
  if (missingMembers(rfb).length > 0 || !withoutExtendedClipboard(RFB)) {
    rfb.disconnect?.();
    throw new Error(unsupportedViewerText);
  }

  let gone = false;
  let clipboardOn = false;
  function end() {
    if (gone) return;
    gone = true;
    rfb.disconnect();
  }
  function refuse(message: string) {
    if (gone) return;
    hooks.refused(message);
    end();
  }

  const resize = rfb._resize.bind(rfb);
  rfb._resize = (width, height) => {
    if (!(width <= maxFramebuffer && height <= maxFramebuffer)) {
      refuse(tooLargeText);
      // Stops noVNC in the middle of the message; receive catches it.
      throw new Error('framebuffer too large');
    }
    resize(width, height);
  };

  const display = rfb._display;
  // Pixels decoded since the render queue was last empty.
  let queued = 0;
  const dataRect = rfb._handleDataRect.bind(rfb);
  rfb._handleDataRect = () => {
    const { x, y, width, height } = rfb._FBU;
    const area = width * height;
    if (display._renderQ.length === 0) queued = 0;
    if (x + width > rfb._fbWidth || y + height > rfb._fbHeight || queued + area > queuedScreens * rfb._fbWidth * rfb._fbHeight) {
      refuse(badDataText);
      throw new Error('rectangle out of bounds');
    }
    // False while the data has not all arrived: not counted yet.
    const done = dataRect();
    if (done) queued += area;
    return done;
  };
  display.imageRect = (x, y, width, height, mime, arr) => {
    if (width === 0 || height === 0 || gone) return;
    const size = imageSize(mime, arr);
    if (width > maxFramebuffer || height > maxFramebuffer || size?.width !== width || size.height !== height) {
      refuse(badImageText);
      return;
    }
    // noVNC draws a "frame" in queue order once it is ready, then closes it.
    const holder: { ready: boolean; frame: ImageBitmap | null; promise: Promise<void> | null } = { ready: false, frame: null, promise: null };
    // A promise that never settles: the queue must not ask again.
    const stop = () => {
      holder.promise = new Promise(() => {});
    };
    holder.promise = createImageBitmap(new Blob([new Uint8Array(arr)], { type: mime })).then(
      (bitmap) => {
        if (gone || bitmap.width !== width || bitmap.height !== height) {
          bitmap.close();
          stop();
          refuse(badImageText);
          return;
        }
        holder.frame = bitmap;
        holder.ready = true;
      },
      () => {
        stop();
        refuse(badImageText);
      },
    );
    display.videoFrame(x, y, width, height, holder);
  };

  // A plain local pointer: the server's shape is never turned into a URL.
  rfb._cursor.change = () => {
    rfb._canvas.style.cursor = 'default';
  };
  rfb._cursor.change();

  const serverCutText = rfb._handleServerCutText.bind(rfb);
  rfb._handleServerCutText = () => {
    const sock = rfb._sock;
    // As noVNC does: the message type byte is put back while waiting.
    if (sock.rQwait('ServerCutText header', 7, 1)) return false;
    const head = sock.rQpeekBytes(7);
    const length = (head[3] << 24) | (head[4] << 16) | (head[5] << 8) | head[6];
    const size = Math.abs(length);
    const oversized = size > maxClipboardBytes;
    // A negative length is the extended clipboard, which was not offered.
    if (!oversized && length >= 0) return serverCutText();
    if (size > maxSkippedBytes) {
      refuse(badDataText);
      throw new Error('clipboard too large');
    }
    if (sock.rQwait('ServerCutText content', 7 + size, 1)) return false;
    sock.rQskipBytes(7 + size);
    if (oversized && clipboardOn) hooks.clipboardTooLarge();
    return true;
  };

  rfb.background = 'var(--terminal-bg)';
  rfb.scaleViewport = true;

  const on = (name: string, run: (detail: Record<string, unknown>) => void) =>
    rfb.addEventListener(name, (e) => run(((e as CustomEvent).detail ?? {}) as Record<string, unknown>));
  on('connect', () => hooks.connected());
  on('disconnect', (d) => {
    const wasGone = gone;
    gone = true;
    if (!wasGone) hooks.disconnected(d.clean === true);
  });
  on('desktopname', (d) => hooks.name(cleanText(d.name, maxNameLength)));
  on('credentialsrequired', (d) => hooks.credentials(Array.isArray(d.types) ? d.types.filter((t) => typeof t === 'string') : []));
  on('securityfailure', (d) => hooks.securityFailed(cleanText(d.reason, 256)));
  // RA2's own server key check is not offered: such a server is refused.
  on('serververification', () => refuse('This server asks to verify its key in a way Lumarack does not support.'));
  on('clipboard', (d) => {
    if (!clipboardOn || typeof d.text !== 'string') return;
    if (utf8Length(d.text) > maxClipboardBytes) hooks.clipboardTooLarge();
    else hooks.clipboard(d.text);
  });

  return {
    receive(data) {
      if (gone) return;
      try {
        channel.onmessage?.({ data });
      } catch {
        refuse(badDataText);
      }
    },
    fit: (v) => (rfb.scaleViewport = v),
    viewOnly: (v) => (rfb.viewOnly = v),
    clipboard(v) {
      clipboardOn = v;
      // A server asking later gets nothing.
      if (!v) rfb._clipboardText = null;
    },
    sendClipboard(text) {
      if (gone || !clipboardOn || utf8Length(text) > maxClipboardBytes) return false;
      rfb.clipboardPasteFrom(text);
      return true;
    },
    sendCredentials: (c) => {
      if (!gone) rfb.sendCredentials(c);
    },
    ctrlAltDel: () => {
      if (!gone) rfb.sendCtrlAltDel();
    },
    focus: () => rfb.focus({ preventScroll: true }),
    releaseKeys: () => {
      if (!gone) rfb._keyboard._allKeysUp();
    },
    dispose: end,
  };
}
