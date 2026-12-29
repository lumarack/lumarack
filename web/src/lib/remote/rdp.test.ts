import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { FakeSocket, stubSockets } from '../terminal/fake-socket.test-util';
import { screenSize } from './rdp';
import { maxClientMessage, openRdpSocket, RdpChannel } from './rdp-channel';
import { scancode } from './scancodes';

beforeEach(stubSockets);
afterEach(() => vi.unstubAllGlobals());

describe('the viewer’s socket', () => {
  it('is the one a pane made, once, whatever address is asked for', () => {
    const channel = new RdpChannel(new FakeSocket('ws://a') as unknown as WebSocket);
    expect(() => openRdpSocket('wss://attacker.example/')).toThrow();
    expect(openRdpSocket(channel.url)).toBe(channel);
    expect(() => openRdpSocket(channel.url)).toThrow();
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('sends in pieces the server takes, never text, and nothing after the end', () => {
    const s = new FakeSocket('ws://a');
    const channel = new RdpChannel(s as unknown as WebSocket);
    channel.send('{"type":"active"}');
    expect(s.sent).toEqual([]);
    channel.send(new Uint8Array(maxClientMessage + 1));
    // The form IronRDP uses.
    channel.send(new Blob([new Uint8Array([1, 2, 3])]));
    channel.send(new Uint8Array(5).buffer);
    const sizes = () => s.sent.map((d) => (d as unknown as Blob).size);
    expect(sizes()).toEqual([maxClientMessage, 1, 3, 5]);
    const closed = vi.fn();
    channel.addEventListener('close', closed);
    channel.ended();
    channel.ended();
    channel.send(new Uint8Array(1));
    expect(closed).toHaveBeenCalledTimes(1);
    expect(s.sent).toHaveLength(4);
    expect(() => openRdpSocket(channel.url)).toThrow();
  });
});

it('keeps the remote screen within what the protocol takes', () => {
  expect(screenSize(1001, 700, 1)).toEqual({ width: 1000, height: 700, scale: 100 });
  expect(screenSize(1000, 700, 1.5)).toEqual({ width: 1500, height: 1050, scale: 150 });
  expect(screenSize(0, 0, NaN)).toEqual({ width: 200, height: 200, scale: 100 });
  expect(screenSize(1e6, 1e6, 100)).toEqual({ width: 8192, height: 8192, scale: 400 });
});

it('knows the keys by their place', () => {
  const want = { Escape: 1, Tab: 0x0f, KeyP: 0x19, Enter: 0x1c, ControlLeft: 0x1d, KeyL: 0x26, Backquote: 0x29, Backslash: 0x2b, Slash: 0x35, Space: 0x39, F1: 0x3b, F10: 0x44, Numpad7: 0x47, Numpad0: 0x52, NumpadDecimal: 0x53, IntlBackslash: 0x56, F12: 0x58, F13: 0x64, Delete: 0xe053, AltRight: 0xe038 };
  for (const [code, n] of Object.entries(want)) expect([code, scancode(code)]).toEqual([code, n]);
  expect(scancode('constructor')).toBeUndefined();
});
