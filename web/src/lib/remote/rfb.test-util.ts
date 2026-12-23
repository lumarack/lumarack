// What the real noVNC needs in jsdom, and a fake VNC server's messages.
import { vi } from 'vitest';

/** The canvas calls noVNC made that draw an image. */
export const drawn: unknown[][] = [];

export function stubCanvas() {
  drawn.length = 0;
  const context = new Proxy(
    {
      createImageData: (w: number, h: number) => ({ width: w, height: h, data: new Uint8ClampedArray(4) }),
      getImageData: () => ({ width: 1, height: 1, data: new Uint8ClampedArray(4) }),
      drawImage: (...args: unknown[]) => void drawn.push(args),
    } as Record<string | symbol, unknown>,
    { get: (target, key) => target[key] ?? (() => {}), set: () => true },
  );
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockImplementation(() => context as never);
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
}

const u16 = (n: number) => [(n >> 8) & 0xff, n & 0xff];
export const u32 = (n: number) => [...u16(n >>> 16), ...u16(n & 0xffff)];
const ascii = (s: string) => [...s].map((c) => c.charCodeAt(0));

/** The server's side of the handshake with no login, up to the security result. */
export const greeting = [ascii('RFB 003.008\n'), [1, 1], u32(0)];

export function serverInit(width: number, height: number, name = 'desk') {
  // 32 bits per pixel, 24 deep, little endian, true colour.
  const format = [32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0];
  return [...u16(width), ...u16(height), ...format, ...u32(name.length), ...ascii(name)];
}

export const cutText = (text: string) => [3, 0, 0, 0, ...u32(text.length), ...ascii(text)];

export const bytes = (v: number[]) => new Uint8Array(v).buffer;
