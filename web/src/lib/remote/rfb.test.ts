// The wrapper against the installed noVNC: if an update renames or changes a
// private member it relies on, these fail.
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  badImageText,
  createViewer,
  imageSize,
  loadRFB,
  maxClipboardBytes,
  missingMembers,
  tooLargeText,
  badDataText,
  unsupportedViewerText,
  type Channel,
  type RfbClass,
  type RfbInstance,
  type ViewerHooks,
} from './rfb';
import { bytes, cutText, drawn, greeting, serverInit, stubCanvas, u32 } from './rfb.test-util';

class TestChannel implements Channel {
  binaryType = '';
  protocol = '';
  readyState = 1;
  onopen = null;
  onmessage: ((e: { data: ArrayBuffer }) => void) | null = null;
  onerror = null;
  onclose = null;
  sent: Uint8Array[] = [];
  closed = false;
  send(d: Uint8Array) {
    this.sent.push(d.slice());
  }
  close() {
    this.closed = true;
  }
}

let Real: RfbClass;
beforeAll(async () => {
  stubCanvas();
  Real = await loadRFB();
});
beforeEach(stubCanvas);
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
});

function open(width = 640, height = 480) {
  const channel = new TestChannel();
  const hooks = {
    connected: vi.fn(),
    disconnected: vi.fn(),
    credentials: vi.fn(),
    securityFailed: vi.fn(),
    name: vi.fn(),
    clipboard: vi.fn(),
    clipboardTooLarge: vi.fn(),
    refused: vi.fn(),
  } satisfies ViewerHooks;
  let rfb!: RfbInstance;
  const Spy = function (...args: ConstructorParameters<RfbClass>) {
    return (rfb = new Real(...args));
  } as unknown as RfbClass;
  Object.assign(Spy, { messages: (Real as unknown as { messages: object }).messages });
  const target = document.body.appendChild(document.createElement('div'));
  const viewer = createViewer(Spy, target, channel, hooks);
  for (const m of [...greeting, serverInit(width, height)]) viewer.receive(bytes(m));
  return { channel, hooks, viewer, rfb, target };
}

describe('noVNC 1.7.0', () => {
  it('has every private member the wrapper replaces', () => {
    const channel = new TestChannel();
    const rfb = new Real(document.body.appendChild(document.createElement('div')), channel);
    expect(missingMembers(rfb)).toEqual([]);
    rfb.disconnect();
  });

  it('connects through the wrapper and never sets a data: or blob: cursor', () => {
    const { hooks, channel, target, rfb } = open();
    expect(hooks.connected).toHaveBeenCalled();
    expect(hooks.name).toHaveBeenCalledWith('desk');
    expect(channel.sent.length).toBeGreaterThan(0);
    rfb._cursor.change(new Uint8Array(4 * 16), 0, 0, 4, 4);
    const canvas = target.querySelector('canvas')!;
    expect(canvas.style.cursor).toBe('default');
    expect(target.innerHTML).not.toMatch(/data:|blob:/);
  });

  it('refuses a connection when a member is missing', () => {
    const disconnect = vi.fn();
    const Other = function () {
      return { disconnect };
    } as unknown as RfbClass;
    expect(() => createViewer(Other, document.body, new TestChannel(), {} as ViewerHooks)).toThrow(unsupportedViewerText);
    expect(disconnect).toHaveBeenCalled();
  });

  it.each([
    [8193, 600],
    [800, 8193],
  ])('refuses a %i × %i screen before the canvas grows', (w, h) => {
    const { hooks, channel, target } = open(w, h);
    expect(hooks.refused).toHaveBeenCalledWith(tooLargeText);
    expect(hooks.connected).not.toHaveBeenCalled();
    expect(channel.closed).toBe(true);
    for (const c of target.querySelectorAll('canvas')) expect(Math.max(c.width, c.height)).toBeLessThanOrEqual(8192);
  });

  it('takes the largest screen allowed', () => {
    expect(open(8192, 16).hooks.refused).not.toHaveBeenCalled();
  });

  it('drops server clipboard text while the clipboard is off, and hands it on when on', () => {
    const { viewer, hooks } = open();
    viewer.receive(bytes(cutText('secret')));
    expect(hooks.clipboard).not.toHaveBeenCalled();
    viewer.clipboard(true);
    viewer.receive(bytes(cutText('hello')));
    expect(hooks.clipboard).toHaveBeenCalledWith('hello');
  });

  it('reads past a clipboard text over the bound, and stays in step', () => {
    const { viewer, hooks } = open();
    viewer.clipboard(true);
    const big = cutText('x'.repeat(maxClipboardBytes + 100));
    viewer.receive(bytes(big.slice(0, 100)));
    viewer.receive(bytes(big.slice(100)));
    expect(hooks.clipboardTooLarge).toHaveBeenCalled();
    viewer.receive(bytes(cutText('after')));
    expect(hooks.clipboard.mock.calls).toEqual([['after']]);
  });

  it('never inflates an extended clipboard text while off', () => {
    const { viewer, hooks } = open();
    // Negative length: extended. The flag is "provide", the rest is not zlib.
    viewer.receive(bytes([3, 0, 0, 0, ...u32(-8 >>> 0), ...u32((1 << 28) | 1), 9, 9, 9, 9]));
    expect(hooks.refused).not.toHaveBeenCalled();
    viewer.clipboard(true);
    viewer.receive(bytes(cutText('after')));
    expect(hooks.clipboard).toHaveBeenCalledWith('after');
  });

  it('does not offer the extended clipboard', () => {
    const { channel } = open();
    const offered = channel.sent.map((m) => [...m].join(','));
    expect(offered.join(';')).not.toContain('192,161,229,206');
  });

  it('refuses a rectangle outside the screen before decoding it', () => {
    const { viewer, hooks, channel } = open(4, 4);
    viewer.receive(bytes([0, 0, 0, 1, 0, 0, 0, 0, 0, 5, 0, 1, ...u32(0)]));
    expect(hooks.refused).toHaveBeenCalledWith(badDataText);
    expect(channel.closed).toBe(true);
  });

  it('refuses more pixels in the queue than a few screens', () => {
    const { viewer, hooks, rfb } = open(4, 4);
    const inner = rfb as unknown as { _decoders: Record<number, unknown> };
    inner._decoders[0] = { decodeRect: () => true };
    const rect = [0, 0, 0, 0, 0, 4, 0, 4, ...u32(0)];
    viewer.receive(bytes([0, 0, 0, 5]));
    // Something waits to be drawn from here on, so nothing is let go.
    rfb._display._renderQ.push({ type: 'frame', frame: { ready: false, promise: new Promise(() => {}) } });
    for (let i = 0; i < 4; i++) viewer.receive(bytes(rect));
    expect(hooks.refused).not.toHaveBeenCalled();
    viewer.receive(bytes(rect));
    expect(hooks.refused).toHaveBeenCalledWith(badDataText);
  });

  it('sends the clipboard only while on and within the bound', () => {
    const { viewer, channel } = open();
    const before = channel.sent.length;
    expect(viewer.sendClipboard('a')).toBe(false);
    viewer.clipboard(true);
    expect(viewer.sendClipboard('x'.repeat(maxClipboardBytes + 1))).toBe(false);
    expect(channel.sent.length).toBe(before);
    expect(viewer.sendClipboard('a')).toBe(true);
    expect(channel.sent.length).toBeGreaterThan(before);
    expect(Math.max(...channel.sent.map((m) => m.length))).toBeLessThanOrEqual(256 << 10);
  });
});

/** The start of a PNG: signature and IHDR with the given size. */
const png = (w: number, h: number) =>
  new Uint8Array([0x89, 0x50, 0x4e, 0x47, 13, 10, 26, 10, ...u32(13), 0x49, 0x48, 0x44, 0x52, ...u32(w), ...u32(h), 8, 6, 0, 0, 0]);
const jpeg = (w: number, h: number) =>
  new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 4, 0, 0, 0xff, 0xc0, 0, 11, 8, h >> 8, h & 0xff, w >> 8, w & 0xff, 1, 1, 0x11, 0]);

describe('server images', () => {
  it('reads the size an image declares', () => {
    expect(imageSize('image/png', png(3, 70000))).toEqual({ width: 3, height: 70000 });
    expect(imageSize('image/jpeg', jpeg(640, 480))).toEqual({ width: 640, height: 480 });
    expect(imageSize('image/png', jpeg(1, 1))).toBeNull();
    expect(imageSize('image/svg+xml', png(1, 1))).toBeNull();
    expect(imageSize('image/jpeg', new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 0]))).toBeNull();
  });

  const settle = () => new Promise((r) => setTimeout(r, 0));

  it('decodes a copy with createImageBitmap, draws it and closes it', async () => {
    const bitmap = { width: 4, height: 2, close: vi.fn() };
    const decode = vi.fn((_blob: Blob) => Promise.resolve(bitmap));
    vi.stubGlobal('createImageBitmap', decode);
    const { rfb, hooks } = open();
    const data = png(4, 2);
    drawn.length = 0;
    rfb._display.imageRect(0, 0, 4, 2, 'image/png', data);
    data.fill(0);
    await settle();
    const blob = decode.mock.calls[0][0];
    expect(blob.type).toBe('image/png');
    expect(new Uint8Array(await blob.arrayBuffer())[0]).toBe(0x89);
    expect(drawn.some((a) => a[0] === bitmap)).toBe(true);
    expect(bitmap.close).toHaveBeenCalled();
    expect(hooks.refused).not.toHaveBeenCalled();
  });

  it('keeps the queue order when a later image decodes first', async () => {
    const first = { width: 4, height: 2, close: vi.fn() };
    const second = { width: 4, height: 2, close: vi.fn() };
    let release!: () => void;
    const decode = vi
      .fn()
      .mockImplementationOnce(() => new Promise((r) => (release = () => r(first))))
      .mockImplementationOnce(() => Promise.resolve(second));
    vi.stubGlobal('createImageBitmap', decode);
    const { rfb } = open();
    drawn.length = 0;
    rfb._display.imageRect(0, 0, 4, 2, 'image/png', png(4, 2));
    rfb._display.imageRect(0, 0, 4, 2, 'image/png', png(4, 2));
    await settle();
    expect(drawn.filter((a) => a[0] === first || a[0] === second)).toEqual([]);
    release();
    await settle();
    expect(drawn.map((a) => a[0]).filter((a) => a === first || a === second)).toEqual([first, second]);
  });

  it.each([
    ['another size than its rectangle', png(5000, 5000)],
    ['no size of its own', new Uint8Array(8)],
  ])('refuses an image with %s, without decoding it', (_, data) => {
    const decode = vi.fn();
    vi.stubGlobal('createImageBitmap', decode);
    const { rfb, hooks, channel } = open();
    rfb._display.imageRect(0, 0, 4, 2, 'image/png', data);
    expect(decode).not.toHaveBeenCalled();
    expect(hooks.refused).toHaveBeenCalledWith(badImageText);
    expect(channel.closed).toBe(true);
  });

  it('refuses an image that does not decode', async () => {
    vi.stubGlobal('createImageBitmap', () => Promise.reject(new Error('no')));
    const { rfb, hooks } = open();
    rfb._display.imageRect(0, 0, 4, 2, 'image/png', png(4, 2));
    await settle();
    expect(hooks.refused).toHaveBeenCalledWith(badImageText);
  });
});
