import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { fakeServer, operator } from '../fake-server.test-util';
import { FakeSocket, stubSockets } from '../terminal/fake-socket.test-util';
import { endText, TerminalSession } from '../terminal/session.svelte';
import { newGroupId } from '../terminal/multiexec';
import {
  defaultSettings,
  listPorts,
  portsOf,
  prefsOf,
  serialQuery,
  serialQueryKeys,
  serialTerminalPath,
  settingsOf,
  settingsText,
  tieState,
  unsupportedText,
  type SerialSettings,
} from './serial';

beforeEach(() => stubSockets());
afterEach(() => vi.unstubAllGlobals());

const s115: SerialSettings = { baud: 115200, data_bits: 8, parity: 'none', stop_bits: 1, flow: 'none' };

describe('serial validators', () => {
  it('takes only the fixed line settings', () => {
    expect(settingsOf(s115)).toEqual(s115);
    for (const bad of [
      null,
      [],
      { ...s115, baud: 1234 },
      { ...s115, baud: '9600' },
      { ...s115, data_bits: 5 },
      { ...s115, parity: 'mark' },
      { ...s115, stop_bits: 3 },
      { ...s115, flow: 'dtr' },
      { baud: 9600 },
    ])
      expect(settingsOf(bad)).toBeNull();
    expect(settingsText(s115)).toBe('115200 8N1');
    expect(settingsText({ ...s115, parity: 'even', stop_bits: 2, flow: 'rtscts' })).toBe('115200 8E2, RTS/CTS');
  });

  it('drops malformed ports and bounds the detail', () => {
    expect(portsOf({ ports: [] })).toBeNull();
    const ports = portsOf([
      { id: 'p1', label: 'COM3', detail: 'USB-Serial (cable to sw-01)' },
      { id: 'p2', label: 'COM4' },
      { id: 'p3', label: 'COM3' },
      { id: '', label: 'COM5' },
      { id: 'p6', label: '' },
      { id: 'p7', label: 'x'.repeat(129) },
      { id: 'p8', label: 'COM8', detail: 5 },
      { id: 9, label: 'COM9' },
      'COM10',
    ]);
    expect(ports).toEqual([
      { id: 'p1', label: 'COM3', detail: 'USB-Serial (cable to sw-01)' },
      { id: 'p2', label: 'COM4', detail: '' },
    ]);
    expect(portsOf([{ id: 'p', label: 'L', detail: 'd'.repeat(500) }])![0].detail).toHaveLength(256);
  });

  it('drops malformed saved ports', () => {
    const got = prefsOf({
      ports: {
        COM3: { settings: s115, host: 'h1', target: 'cable to sw-01' },
        COM4: { settings: s115, host: '' },
        COM5: { settings: { ...s115, baud: 1 }, host: '', target: '' },
        COM6: { settings: s115, host: 5, target: '' },
        COM7: 'x',
        '': { settings: s115, host: '', target: '' },
      },
    });
    expect([...got!.keys()]).toEqual(['COM3', 'COM4']);
    expect(got!.get('COM4')).toEqual({ settings: s115, host: '', target: '' });
    expect(prefsOf({ ports: {} })!.size).toBe(0);
    expect(prefsOf({})).toBeNull();
    expect(prefsOf(null)).toBeNull();
  });

  it('says whether a tied host’s cable link changed', () => {
    const port = { id: 'p1', label: 'COM3', detail: 'cable to sw-01' };
    expect(tieState(undefined, port)).toBe('none');
    expect(tieState({ settings: s115, host: '', target: 'anything' }, port)).toBe('none');
    expect(tieState({ settings: s115, host: 'h1', target: 'cable to sw-01' }, port)).toBe('same');
    expect(tieState({ settings: s115, host: 'h1', target: 'cable to sw-02' }, port)).toBe('changed');
    expect(tieState({ settings: s115, host: 'h1', target: '' }, port)).toBe('changed');
    expect(tieState({ settings: s115, host: 'h1', target: '' }, { ...port, detail: '' })).toBe('same');
  });
});

describe('serial socket query', () => {
  it('emits only allowed keys, and confirm=prod only with a host', () => {
    expect(serialQuery(defaultSettings)).toEqual({ baud: '9600', data_bits: '8', parity: 'none', stop_bits: '1', flow: 'none' });
    expect(serialQuery(s115, 'h1')).toMatchObject({ baud: '115200', host: 'h1' });
    expect(serialQuery(s115, 'h1')).not.toHaveProperty('confirm');
    expect(serialQuery(s115, 'h1', true)).toMatchObject({ host: 'h1', confirm: 'prod' });
    expect(serialQuery(s115, '', true)).not.toHaveProperty('confirm');
    for (const q of [serialQuery(defaultSettings), serialQuery(s115, 'h1', true)])
      for (const k of Object.keys(q)) expect(serialQueryKeys as readonly string[]).toContain(k);
  });

  it('builds the socket URL with the extra query, and refuses other keys', async () => {
    fakeServer({ 'GET /api/session': { status: 200, body: operator } });
    const api = new Api(() => {});
    await api.session();
    api.terminalSocket(serialTerminalPath('w1', 'p 1'), 80, 24, undefined, serialQuery(s115, 'h1', true));
    const url = new URL(FakeSocket.all[0].url);
    expect(url.pathname).toBe('/api/workspaces/w1/serial/p%201/terminal');
    expect(Object.fromEntries(url.searchParams)).toEqual({
      cols: '80',
      rows: '24',
      baud: '115200',
      data_bits: '8',
      parity: 'none',
      stop_bits: '1',
      flow: 'none',
      host: 'h1',
      confirm: 'prod',
    });
    expect(() => api.terminalSocket(serialTerminalPath('w1', 'p1'), 80, 24, undefined, { cols: '1' })).toThrow();
    expect(() => api.terminalSocket(serialTerminalPath('w1', 'p1'), 80, 24, undefined, { mode: 'x' })).toThrow();
    expect(() => serialTerminalPath('w1', '')).toThrow();
  });

  it('shows macOS’s 501 unsupported as its own state', async () => {
    fakeServer({
      'GET /api/session': { status: 200, body: operator },
      'GET /api/workspaces/w1/serial/ports': { status: 501, body: { error: 'nope', code: 'unsupported' } },
    });
    const api = new Api(() => {});
    await api.session();
    expect(await listPorts(api, 'w1')).toEqual({ ok: false, unsupported: true, message: unsupportedText });
  });
});

describe('serial session (T10.5b2)', () => {
  function openSerial() {
    const sock = new FakeSocket('ws://x/');
    const s = new TerminalSession(sock as unknown as WebSocket, () => {}, () => 0, null, { serial: true });
    return { sock, s };
  }
  const connected = (extra = '') => `{"type":"connected","recording":false,"port":"COM3","settings":${JSON.stringify(s115)}${extra}}`;

  it('sends BREAK only once connected, and only confirmed', () => {
    const { sock, s } = openSerial();
    s.sendBreak();
    expect(sock.controls()).toEqual([]);
    sock.receive(connected());
    expect(s.port).toBe('COM3');
    expect(s.settings).toEqual(s115);
    s.sendBreak();
    expect(sock.controls()).toEqual([{ type: 'break', confirmed: true }]);
  });

  it('sends no stats, group, live or detach message', async () => {
    const { sock, s } = openSerial();
    sock.receive(connected());
    s.setStats(true);
    s.joinGroup(newGroupId(), false);
    s.setLive(true);
    expect(await s.detach()).toBeNull();
    expect(s.phase).toBe('connected');
    s.resize(100, 30);
    expect(sock.controls()).toEqual([{ type: 'resize', cols: 100, rows: 30 }]);
  });

  it('checks settings again, in what it hears and what it sends', () => {
    const { sock, s } = openSerial();
    s.applySettings(s115);
    expect(sock.controls()).toEqual([]);
    sock.receive('{"type":"connected","port":"COM3","settings":{"baud":1,"data_bits":8,"parity":"none","stop_bits":1,"flow":"none"}}');
    expect(s.settings).toBeNull();
    s.applySettings({ ...s115, baud: 12345 as 9600 });
    s.applySettings({ ...s115, parity: 'mark' as 'odd' });
    expect(sock.controls()).toEqual([]);
    s.applySettings({ ...s115, baud: 9600, parity: 'even' });
    expect(sock.controls()).toEqual([{ type: 'settings', settings: { baud: 9600, data_bits: 8, parity: 'even', stop_bits: 1, flow: 'none' } }]);
    expect(s.settings?.baud).toBe(9600);
  });

  it('an SSH session never sends a break or settings', () => {
    const sock = new FakeSocket('ws://x/');
    const s = new TerminalSession(sock as unknown as WebSocket, () => {});
    sock.receive('{"type":"connected"}');
    s.sendBreak();
    s.applySettings(s115);
    expect(sock.controls()).toEqual([]);
  });

  it('has constant texts for the serial end reasons', () => {
    expect(endText('locked', true)).toBe('The app was locked.');
    expect(endText('quit', true)).toBe('The app was closed.');
    expect(endText('device', true)).toBe('The serial port is gone. Check the cable.');
    expect(endText('device_lost', true)).toBe('The serial port is gone. Check the cable.');
    expect(endText('gone', true)).toBe('The serial port is gone. Check the cable.');
    expect(endText('session_ended', true)).toContain('Log in again');
    expect(endText('busy', false)).toBe('The terminal could not connect to the server.');
  });
});
