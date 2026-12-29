// The Remote Desktop viewer (R0.19D): IronRDP, compiled to WebAssembly, is
// loaded with the first pane that opens one. This is all that touches it: it
// draws into one canvas, gets keys and the pointer, and hands on text only
// within limits (T229). The login goes to it and is dropped here.
import { cleanText, maxClipboardBytes, maxFramebuffer, tooLargeText } from './rfb';
import { lockKeys, modifierKeys, scancode } from './scancodes';

interface RdpEvent {
  free?(): void;
}
interface ClipboardData {
  addText(mime: string, text: string): void;
  items(): { mimeType(): string; value(): unknown }[];
}
interface Session {
  applyInputs(t: unknown): void;
  desktopSize(): { width: number; height: number };
  onClipboardPaste(data: ClipboardData): Promise<void>;
  releaseAllInputs(): void;
  resize(width: number, height: number, scale?: number): void;
  run(): Promise<{ reason(): string }>;
  shutdown(): void;
  synchronizeLockKeys(scroll: boolean, num: boolean, caps: boolean, kana: boolean): void;
}
type Builder = Record<string, (...args: unknown[]) => unknown> & { connect(): Promise<Session> };

/** What Lumarack uses of the package. */
export interface RdpModule {
  init(level: string): Promise<void>;
  Backend: {
    SessionBuilder: new () => Builder;
    DesktopSize: new (width: number, height: number) => unknown;
    InputTransaction: new () => { addEvent(e: RdpEvent): void };
    ClipboardData: new () => ClipboardData;
    DeviceEvent: {
      keyPressed(code: number): RdpEvent;
      keyReleased(code: number): RdpEvent;
      mouseButtonPressed(button: number): RdpEvent;
      mouseButtonReleased(button: number): RdpEvent;
      mouseMove(x: number, y: number): RdpEvent;
      wheelRotations(vertical: boolean, amount: number, unit: number): RdpEvent;
    };
  };
  credentialsCallback(callback: () => unknown): unknown;
  displayControl(on: boolean): unknown;
  desktopScaleFactor(percent: number): unknown;
}

let loading: Promise<RdpModule> | null = null;

/** Loads the viewer once; a failure is tried again the next time. */
export function loadRdp(): Promise<RdpModule> {
  loading ??= (async () => {
    const m = (await import('@devolutions/iron-remote-desktop-rdp')) as unknown as RdpModule;
    await m.init('ERROR');
    return m;
  })().catch((e: unknown) => {
    loading = null;
    throw e;
  });
  return loading;
}

export interface RdpLogin {
  username: string;
  domain: string;
  password: string;
}

export interface ScreenSize {
  width: number;
  height: number;
  /** The server's own scale in percent, as this screen's. */
  scale: number;
}

/** The size of the remote screen for a pane of css pixels: this screen's own pixels, in steps the protocol takes. */
export function screenSize(width: number, height: number, ratio: number): ScreenSize {
  const clamp = (n: number, min: number, max: number) => Math.min(max, Math.max(min, n));
  const r = clamp(Number.isFinite(ratio) ? ratio : 1, 1, 4);
  return {
    width: clamp(Math.floor(width * r), 200, 8192) & ~3,
    height: clamp(Math.floor(height * r), 200, 8192),
    scale: clamp(Math.round(r * 100), 100, 500),
  };
}

export interface RdpHooks {
  /** Text the server put on the clipboard. */
  clipboard: (text: string) => void;
  clipboardTooLarge: () => void;
}

export interface RdpOptions {
  canvas: HTMLCanvasElement;
  /** A small canvas over the screen, for the server's pointer. */
  pointer: HTMLCanvasElement;
  /** The address of the pane's channel. */
  url: string;
  login: RdpLogin;
  size: ScreenSize;
  clipboard: boolean;
  hooks: RdpHooks;
}

/** Why the viewer failed, in words. refused: the server turned the login down. */
export class RdpError extends Error {
  readonly refused: boolean;
  /** The viewer said what it was, rather than only that something ended. */
  readonly known: boolean;
  constructor(message: string, refused = false, known = true) {
    super(message);
    this.refused = refused;
    this.known = known;
  }
}

const kinds: Record<number, [string, boolean]> = {
  1: ['The server refused the user name or the password.', true],
  2: ['The server refused the login. Check the user name, the domain and the password, and whether the account is locked.', true],
  3: ['The login is right, but this account may not log in with Remote Desktop on this server.', true],
  6: ['The server asks for a kind of login that Lumarack does not have. Use this computer’s own Remote Desktop.', false],
};

export function rdpError(e: unknown): RdpError {
  let kind: unknown;
  try {
    kind = (e as { kind?: () => unknown })?.kind?.();
  } catch {
    // Not one of the viewer's errors.
  }
  const known = kinds[kind as number];
  return known ? new RdpError(known[0], known[1]) : new RdpError('The Remote Desktop connection ended.', false, false);
}

const maxPointer = 384;
const pngStart = 'data:image/png;base64,';

/** The server's pointer as an image. Drawn, not set as a style: the page's policy has no data: addresses. */
async function pointerImage(url: unknown): Promise<ImageBitmap | null> {
  if (typeof url !== 'string' || !url.startsWith(pngStart) || url.length > 2 << 20) return null;
  try {
    const bytes = Uint8Array.from(atob(url.slice(pngStart.length)), (c) => c.charCodeAt(0));
    const image = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
    if (image.width <= maxPointer && image.height <= maxPointer) return image;
    image.close();
  } catch {
    // Not an image: the usual arrow stays.
  }
  return null;
}

export class RdpViewer {
  /** Settles when the session ends: the server's reason, or an RdpError. */
  readonly ended: Promise<string>;
  #m: RdpModule;
  #session: Session;
  #canvas: HTMLCanvasElement;
  #pointer: Pointer;
  #sync = true;
  #gone = false;

  private constructor(m: RdpModule, session: Session, canvas: HTMLCanvasElement, pointer: Pointer) {
    this.#m = m;
    this.#session = session;
    this.#canvas = canvas;
    this.#pointer = pointer;
    this.ended = session.run().then(
      (info) => cleanText(info.reason(), 256),
      (e) => Promise.reject(rdpError(e)),
    );
    // Whoever waits for it hears of it; a pane that is gone does not.
    this.ended.catch(() => {});
  }

  /** Connects and logs in. The login is not kept, however it ends. */
  static async connect(m: RdpModule, o: RdpOptions): Promise<RdpViewer> {
    const { SessionBuilder, DesktopSize, ClipboardData } = m.Backend;
    const pointer = new Pointer(o.canvas, o.pointer);
    let login: RdpLogin | null = o.login;
    const b = new SessionBuilder();
    b.proxyAddress(o.url);
    b.webSocketProtocols([]);
    b.destination('server');
    b.serverDomain('');
    b.username('');
    b.password('');
    b.authToken('none');
    b.renderCanvas(o.canvas);
    b.setCursorStyleCallbackContext(pointer);
    b.setCursorStyleCallback(pointer.show);
    let session: Session | null = null;
    let tooLarge = false;
    b.canvasResizedCallback(() => {
      tooLarge ||= o.canvas.width > maxFramebuffer || o.canvas.height > maxFramebuffer;
      if (tooLarge) session?.shutdown();
      pointer.place();
    });
    b.extension(
      m.credentialsCallback(() => {
        const l = login;
        login = null;
        return l && { username: l.username, password: l.password, domain: l.domain || undefined };
      }),
    );
    b.extension(m.displayControl(true));
    b.extension(m.desktopScaleFactor(o.size.scale));
    b.desktopSize(new DesktopSize(o.size.width, o.size.height));
    // Without these two, the server gets no clipboard at all (T123).
    if (o.clipboard) {
      b.remoteClipboardChangedCallback((data: ClipboardData) => {
        for (const item of data.items()) {
          const text = item.mimeType() === 'text/plain' ? item.value() : null;
          if (typeof text !== 'string') continue;
          if (tooLong(text)) o.hooks.clipboardTooLarge();
          else o.hooks.clipboard(text);
          return;
        }
      });
      b.forceClipboardUpdateCallback(() => void session?.onClipboardPaste(new ClipboardData()).catch(() => {}));
    }
    try {
      session = await b.connect();
    } catch (e) {
      pointer.hide();
      throw rdpError(e);
    } finally {
      login = null;
      o.login.password = '';
    }
    const size = session.desktopSize();
    if (tooLarge || size.width > maxFramebuffer || size.height > maxFramebuffer) {
      pointer.hide();
      session.shutdown();
      throw new RdpError(tooLargeText);
    }
    o.canvas.width = size.width;
    o.canvas.height = size.height;
    return new RdpViewer(m, session, o.canvas, pointer);
  }

  #apply(...events: RdpEvent[]) {
    if (this.#gone) return;
    const t = new this.#m.Backend.InputTransaction();
    for (const e of events) t.addEvent(e);
    this.#session.applyInputs(t);
  }

  #locks(e: KeyboardEvent | MouseEvent) {
    const on = (key: string) => e.getModifierState(key);
    if (!this.#gone) this.#session.synchronizeLockKeys(on('ScrollLock'), on('NumLock'), on('CapsLock'), on('KanaMode'));
    this.#sync = false;
  }

  /** A key event of the canvas; false when RDP has no such key. */
  key(e: KeyboardEvent): boolean {
    if (lockKeys.has(e.code)) {
      this.#locks(e);
      return true;
    }
    const code = scancode(e.code);
    if (code === undefined) return false;
    if (this.#sync) this.#locks(e);
    if (e.repeat && modifierKeys.has(e.code)) return true;
    const { keyPressed, keyReleased } = this.#m.Backend.DeviceEvent;
    this.#apply(e.type === 'keyup' ? keyReleased(code) : keyPressed(code));
    return true;
  }

  /** Presses keys in order and lets them go in reverse. */
  press(...names: string[]) {
    const { keyPressed, keyReleased } = this.#m.Backend.DeviceEvent;
    const list = names.map((n) => scancode(n)!);
    this.#apply(...list.map((c) => keyPressed(c)), ...list.reverse().map((c) => keyReleased(c)));
  }

  move(e: MouseEvent) {
    const box = this.#canvas.getBoundingClientRect();
    if (!box.width || !box.height) return;
    const at = (v: number, size: number) => Math.min(size - 1, Math.max(0, Math.round(v)));
    const x = at(((e.clientX - box.left) * this.#canvas.width) / box.width, this.#canvas.width);
    const y = at(((e.clientY - box.top) * this.#canvas.height) / box.height, this.#canvas.height);
    this.#pointer.moveTo(e.clientX - box.left, e.clientY - box.top);
    this.#apply(this.#m.Backend.DeviceEvent.mouseMove(x, y));
  }

  button(e: MouseEvent, down: boolean) {
    if (e.button < 0 || e.button > 4) return;
    if (this.#sync) this.#locks(e);
    this.move(e);
    const { mouseButtonPressed, mouseButtonReleased } = this.#m.Backend.DeviceEvent;
    this.#apply(down ? mouseButtonPressed(e.button) : mouseButtonReleased(e.button));
  }

  wheel(e: WheelEvent) {
    const vertical = e.deltaY !== 0;
    const amount = vertical ? e.deltaY : e.deltaX;
    if (amount) this.#apply(this.#m.Backend.DeviceEvent.wheelRotations(vertical, -amount, e.deltaMode));
  }

  /** The keyboard or the pointer left: nothing stays pressed, and the lock keys are told again. */
  releaseKeys() {
    if (!this.#gone) this.#session.releaseAllInputs();
    this.#sync = true;
  }

  resize(size: ScreenSize) {
    if (!this.#gone) this.#session.resize(size.width, size.height, size.scale);
  }

  /** Puts text on the server's clipboard; false when it is too long. */
  sendClipboard(text: string): boolean {
    if (this.#gone || tooLong(text)) return false;
    const data = new this.#m.Backend.ClipboardData();
    data.addText('text/plain', text);
    void this.#session.onClipboardPaste(data).catch(() => {});
    return true;
  }

  dispose() {
    if (this.#gone) return;
    this.#gone = true;
    this.#pointer.hide();
    try {
      this.#session.shutdown();
    } catch {
      // It had ended already.
    }
  }
}

const tooLong = (text: string) => text.length > maxClipboardBytes || new TextEncoder().encode(text).length > maxClipboardBytes;

/** The server's pointer, drawn at the place of this computer's own, which is hidden meanwhile. */
class Pointer {
  #canvas: HTMLCanvasElement;
  #over: HTMLCanvasElement;
  #x = 0;
  #y = 0;
  #hotX = 0;
  #hotY = 0;
  #turn = 0;

  constructor(canvas: HTMLCanvasElement, over: HTMLCanvasElement) {
    this.#canvas = canvas;
    this.#over = over;
    this.hide();
  }

  /** The viewer's callback: 'hidden', 'default' or 'url' with an image and its hot spot. */
  show = (kind: unknown, image: unknown, hotX: unknown, hotY: unknown) => {
    const turn = ++this.#turn;
    if (kind !== 'url') {
      this.#over.hidden = true;
      this.#canvas.style.cursor = kind === 'hidden' ? 'none' : 'default';
      return;
    }
    void pointerImage(image).then((bitmap) => {
      if (turn !== this.#turn) return bitmap?.close();
      const g = bitmap && this.#over.getContext('2d');
      if (!bitmap || !g) {
        this.hide();
        return;
      }
      this.#over.width = bitmap.width;
      this.#over.height = bitmap.height;
      g.drawImage(bitmap, 0, 0);
      bitmap.close();
      this.#hotX = Number(hotX) || 0;
      this.#hotY = Number(hotY) || 0;
      this.#over.hidden = false;
      this.#canvas.style.cursor = 'none';
      this.place();
    });
  };

  /** Back to this computer's own arrow. */
  hide() {
    this.#turn++;
    this.#over.hidden = true;
    this.#canvas.style.cursor = 'default';
  }

  moveTo(x: number, y: number) {
    this.#x = x;
    this.#y = y;
    this.place();
  }

  place() {
    if (this.#over.hidden) return;
    // As large as the screen under it is drawn.
    const k = this.#canvas.width ? this.#canvas.clientWidth / this.#canvas.width : 1;
    const s = this.#over.style;
    s.width = `${this.#over.width * k}px`;
    s.height = `${this.#over.height * k}px`;
    s.left = `${this.#canvas.offsetLeft + this.#x - this.#hotX * k}px`;
    s.top = `${this.#canvas.offsetTop + this.#y - this.#hotY * k}px`;
  }
}
