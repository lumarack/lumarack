import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { fakeServer, operator } from '../fake-server.test-util';
import { clean, getEndpointStatus, listStatus, maxMessage, maxName, power } from './api';
import { hostStatus } from './summary';

const ws = '/api/workspaces/w1';
const at = '2026-12-04T10:00:00Z';

const row = (over: Record<string, unknown> = {}) => ({
  host_id: 'h1',
  endpoint_id: 'e1',
  state: 'ok',
  power: 'On',
  health: 'OK',
  alerts: 0,
  collected_at: at,
  stale: false,
  ...over,
});

const snapshot = (over: Record<string, unknown> = {}) => ({
  systems: [
    {
      id: 'System.Embedded.1',
      power_state: 'On',
      health: 'OK',
      health_rollup: 'Warning',
      conditions: [{ severity: 'Warning', message_id: 'PSU0001', message: 'PSU 1 lost input', timestamp: at }],
      allowed_reset_types: ['On', 'ForceOff', 'PowerCycle'],
    },
  ],
  chassis: [
    {
      id: 'System.Embedded.1',
      health: 'OK',
      health_rollup: 'OK',
      conditions: [],
      temperatures: [{ name: 'Inlet', value: 21.5, units: 'Cel', health: 'OK' }],
      fans: [{ name: 'Fan1', value: null, units: 'RPM', health: '' }],
    },
  ],
  dropped: 0,
  skipped: 0,
  ...over,
});

const status = (over: Record<string, unknown> = {}) => ({
  host_id: 'h1',
  endpoint_id: 'e1',
  state: 'ok',
  collected_at: at,
  stale: false,
  snapshot: snapshot(),
  ...over,
});

afterEach(() => vi.unstubAllGlobals());

describe('clean', () => {
  it('drops control and bidirectional formatting characters and cuts the length', () => {
    const rlo = String.fromCodePoint(0x202e);
    const zwsp = String.fromCodePoint(0x200b);
    const nel = String.fromCodePoint(0x85);
    expect(clean(`a${rlo}b${zwsp}c\u0007d${nel}e\n`, 64)).toBe('abcde');
    const tag = String.fromCodePoint(0xe0041);
    const shy = String.fromCodePoint(0xad);
    const vs16 = String.fromCodePoint(0xfe0f);
    const filler = String.fromCodePoint(0x3164);
    expect(clean(`a${tag}b${shy}c${vs16}d${filler}e`, 64)).toBe('abcde');
    expect(clean('x'.repeat(300), maxMessage)).toHaveLength(maxMessage);
    // Code points, not UTF-16 units: an emoji is never cut in half.
    expect(clean('😀😀😀', 2)).toBe('😀😀');
  });
});

describe('listStatus', () => {
  it('maps rows to camelCase values', async () => {
    fakeServer({ [`GET ${ws}/redfish/status`]: { status: 200, body: [row(), row({ endpoint_id: 'e2', power: 'PoweringOff', health: 'Critical', alerts: 2, collected_at: null, state: 'unknown' })] } });
    const res = await listStatus(new Api(() => {}), 'w1');
    expect(res.ok && res.data).toEqual([
      { hostId: 'h1', endpointId: 'e1', state: 'ok', power: 'on', health: 'ok', alerts: 0, collectedAt: new Date(at), stale: false },
      { hostId: 'h1', endpointId: 'e2', state: 'unknown', power: 'poweringOff', health: 'critical', alerts: 2, collectedAt: null, stale: false },
    ]);
  });

  it('drops malformed rows and reads unknown values as unknown or error', async () => {
    const body = [
      row({ power: 'Exploding', health: 'Great', state: 'sleeping' }),
      row({ host_id: 7 }),
      row({ alerts: -1 }),
      row({ stale: 'no' }),
      row({ collected_at: 5 }),
      'row',
    ];
    fakeServer({ [`GET ${ws}/redfish/status`]: { status: 200, body } });
    const res = await listStatus(new Api(() => {}), 'w1');
    expect(res.ok && res.data).toEqual([expect.objectContaining({ power: 'unknown', health: 'unknown', state: 'error' })]);
  });

  it('refuses an answer that is not a list', async () => {
    fakeServer({ [`GET ${ws}/redfish/status`]: { status: 200, body: { rows: [] } } });
    const res = await listStatus(new Api(() => {}), 'w1');
    expect(res.ok).toBe(false);
  });
});

describe('getEndpointStatus', () => {
  const path = `${ws}/hosts/h1/endpoints/e1/redfish`;

  it('maps the snapshot and keeps only the four reset types', async () => {
    fakeServer({ [`GET ${path}`]: { status: 200, body: status() } });
    const res = await getEndpointStatus(new Api(() => {}), 'w1', 'h1', 'e1');
    if (!res.ok) throw new Error(res.message);
    const s = res.data.snapshot!;
    expect(s.systems[0]).toEqual({
      id: 'System.Embedded.1',
      power: 'on',
      health: 'ok',
      healthRollup: 'warning',
      conditions: [{ severity: 'warning', messageId: 'PSU0001', message: 'PSU 1 lost input', timestamp: at }],
      allowedResetTypes: ['On', 'ForceOff'],
    });
    expect(s.chassis[0].temperatures).toEqual([{ name: 'Inlet', value: 21.5, units: 'Cel', health: 'ok' }]);
    expect(s.chassis[0].fans).toEqual([{ name: 'Fan1', value: null, units: 'RPM', health: 'unknown' }]);
  });

  it('leaves allowed reset types out when the server leaves them out (a viewer)', async () => {
    const body = status();
    delete (body.snapshot.systems[0] as Record<string, unknown>).allowed_reset_types;
    fakeServer({ [`GET ${path}`]: { status: 200, body } });
    const res = await getEndpointStatus(new Api(() => {}), 'w1', 'h1', 'e1');
    expect(res.ok && res.data.snapshot!.systems[0].allowedResetTypes).toBeUndefined();
  });

  it('reads a null snapshot before the first poll', async () => {
    fakeServer({ [`GET ${path}`]: { status: 200, body: status({ state: 'pin_unconfirmed', collected_at: null, snapshot: null }) } });
    const res = await getEndpointStatus(new Api(() => {}), 'w1', 'h1', 'e1');
    expect(res.ok && res.data).toEqual({ hostId: 'h1', endpointId: 'e1', state: 'pin_unconfirmed', collectedAt: null, stale: false, snapshot: null, actionsOff: false });
  });

  it('cleans hostile strings, drops malformed items and counts them', async () => {
    const hostile = `<img src=x onerror=alert(1)>${String.fromCodePoint(0x202e)}${'m'.repeat(400)}`;
    const body = status({
      snapshot: snapshot({
        dropped: 1,
        systems: [
          {
            id: 'S'.repeat(100),
            power_state: 'On',
            health: 'OK',
            health_rollup: 'OK',
            conditions: [{ severity: 'Critical', message_id: 'X', message: hostile, timestamp: at }, { severity: 'OK', message: 5 }],
          },
        ],
        chassis: [
          {
            id: 'C1',
            health: 'OK',
            health_rollup: 'OK',
            conditions: [],
            temperatures: [{ name: 'T', value: 'hot', units: 'Cel', health: 'OK' }, { name: 'T2', value: 40, units: 'Kelvin', health: 'OK' }],
            fans: [],
          },
        ],
      }),
    });
    fakeServer({ [`GET ${path}`]: { status: 200, body } });
    const res = await getEndpointStatus(new Api(() => {}), 'w1', 'h1', 'e1');
    if (!res.ok) throw new Error(res.message);
    const s = res.data.snapshot!;
    expect(s.systems[0].id).toHaveLength(maxName);
    const msg = s.systems[0].conditions[0].message;
    expect(msg).toHaveLength(maxMessage);
    expect(msg.startsWith('<img src=x onerror=alert(1)>m')).toBe(true);
    expect(s.systems[0].conditions).toHaveLength(1);
    expect(s.chassis[0].temperatures).toEqual([{ name: 'T2', value: 40, units: '', health: 'ok' }]);
    // The server's one plus the condition and the reading dropped here.
    expect(s.dropped).toBe(3);
  });

  it('keeps at most the server bounds of items', async () => {
    const reading = { name: 'r', value: 1, units: 'Cel', health: 'OK' };
    const chassis = { id: 'C', health: 'OK', health_rollup: 'OK', conditions: [], temperatures: Array(200).fill(reading), fans: [] };
    fakeServer({ [`GET ${path}`]: { status: 200, body: status({ snapshot: snapshot({ chassis: Array(6).fill(chassis) }) }) } });
    const res = await getEndpointStatus(new Api(() => {}), 'w1', 'h1', 'e1');
    if (!res.ok) throw new Error(res.message);
    expect(res.data.snapshot!.chassis).toHaveLength(4);
    expect(res.data.snapshot!.chassis[0].temperatures).toHaveLength(128);
  });

  it('refuses a malformed answer', async () => {
    fakeServer({ [`GET ${path}`]: { status: 200, body: status({ snapshot: { systems: 'no' } }) } });
    const res = await getEndpointStatus(new Api(() => {}), 'w1', 'h1', 'e1');
    expect(res.ok).toBe(false);
  });
});

describe('hostStatus', () => {
  const now = new Date('2026-12-04T10:20:00Z');
  const r = (over: Record<string, unknown> = {}) => ({
    hostId: 'h1',
    endpointId: 'e1',
    state: 'ok' as const,
    power: 'on' as const,
    health: 'ok' as const,
    alerts: 0,
    collectedAt: new Date(at),
    stale: false,
    ...over,
  });

  it.each([
    [r(), 'on', 'power on, healthy'],
    [r({ power: 'off' }), 'off', 'power off, healthy'],
    [r({ health: 'warning', alerts: 1 }), 'warning', 'power on, health warning, 1 alert'],
    [r({ health: 'critical', alerts: 2 }), 'critical', 'power on, health critical, 2 alerts'],
    [r({ stale: true }), 'stale', 'power on, healthy, status from 20 min ago'],
    [r({ state: 'unknown', collectedAt: null }), 'pending', 'status not collected yet'],
    [r({ state: 'no_profile', collectedAt: null }), 'pending', 'status no BMC credential profile'],
    [r({ state: 'auth_failed' }), 'failing', 'status unavailable: BMC refused the credential'],
    [r({ state: 'pin_changed' }), 'failing', 'status unavailable: certificate changed'],
    [r({ power: 'unknown', health: 'unknown' }), 'pending', 'power unknown, health unknown'],
  ])('%#: names the case and says it in words', (row, indicator, text) => {
    expect(hostStatus([row as never], now)).toEqual({ indicator, text, endpoints: 1 });
  });

  it('takes the worst of several BMCs', () => {
    const s = hostStatus([r(), r({ endpointId: 'e2', state: 'timeout' }), r({ endpointId: 'e3', health: 'critical' })] as never, now);
    expect(s).toEqual({ indicator: 'failing', text: 'status unavailable: BMC timed out (worst of 3 BMCs)', endpoints: 3 });
  });

  it('has nothing for a host without rows', () => {
    expect(hostStatus([], now)).toBeNull();
  });
});

describe('power', () => {
  const path = `${ws}/hosts/h%2F1/endpoints/e1/redfish/power`;

  it('posts the System and reset type once, with the session CSRF token', async () => {
    const srv = fakeServer({
      'GET /api/session': { status: 200, body: operator },
      [`POST ${path}`]: { status: 202, body: { status: 'accepted' } },
    });
    const api = new Api(() => {});
    await api.session();
    const res = await power(api, 'w1', 'h/1', 'e1', 'System.Embedded.1', 'GracefulRestart');
    expect(res.ok).toBe(true);
    expect(srv.writes()).toHaveLength(1);
    expect(srv.bodyOf('POST', path)).toEqual({ system: 'System.Embedded.1', reset_type: 'GracefulRestart' });
    expect(new Headers(srv.writes()[0].init.headers).get('X-CSRF-Token')).toBe('csrf-operator');
  });

  it('keeps the refusal code and the Retry-After wait', async () => {
    fakeServer({
      [`POST ${path}`]: { status: 429, body: { error: 'x', code: 'rate_limited' }, headers: { 'Retry-After': '7' } },
    });
    const res = await power(new Api(() => {}), 'w1', 'h/1', 'e1', 'S1', 'On');
    expect(res).toMatchObject({ ok: false, kind: 'throttled', code: 'rate_limited', retryAfter: 7 });
  });
});
