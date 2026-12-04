import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { fakeServer } from '../fake-server.test-util';
import { RedfishStatus, statusRefreshMs } from './status.svelte';

const path = 'GET /api/workspaces/w1/redfish/status';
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

let hidden = false;

beforeEach(() => {
  vi.useFakeTimers();
  hidden = false;
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function setHidden(v: boolean) {
  hidden = v;
  document.dispatchEvent(new Event('visibilitychange'));
}

const reads = (calls: { method: string; path: string }[]) => calls.filter((c) => `${c.method} ${c.path}` === path).length;

describe('RedfishStatus', () => {
  it('reads on start and then every minute, and groups rows by host', async () => {
    const server = fakeServer({ [path]: { status: 200, body: [row(), row({ endpoint_id: 'e2', health: 'Warning', alerts: 1 }), row({ host_id: 'h2', power: 'Off' })] } });
    const s = new RedfishStatus(new Api(() => {}), 'w1', () => new Date('2026-12-04T10:01:00Z'));
    s.start();
    await vi.advanceTimersByTimeAsync(0);
    expect(reads(server.calls)).toBe(1);
    expect(s.byHost('h1')).toEqual({ indicator: 'warning', text: 'power on, health warning, 1 alert (worst of 2 BMCs)', endpoints: 2 });
    expect(s.byHost('h2')?.indicator).toBe('off');
    expect(s.byHost('h3')).toBeNull();
    expect(s.rowsOf('h1')).toHaveLength(2);

    await vi.advanceTimersByTimeAsync(statusRefreshMs - 1);
    expect(reads(server.calls)).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(reads(server.calls)).toBe(2);
    s.stop();
  });

  it('reads nothing while the page is hidden, and reads once when it shows again', async () => {
    const server = fakeServer({ [path]: { status: 200, body: [row()] } });
    let now = new Date('2026-12-04T10:00:00Z');
    const s = new RedfishStatus(new Api(() => {}), 'w1', () => now);
    s.start();
    await vi.advanceTimersByTimeAsync(0);
    setHidden(true);
    await vi.advanceTimersByTimeAsync(statusRefreshMs * 5);
    expect(reads(server.calls)).toBe(1);

    now = new Date(now.getTime() + statusRefreshMs * 5);
    setHidden(false);
    await vi.advanceTimersByTimeAsync(0);
    expect(reads(server.calls)).toBe(2);

    // Shown again soon after a read: nothing more.
    setHidden(true);
    setHidden(false);
    await vi.advanceTimersByTimeAsync(0);
    expect(reads(server.calls)).toBe(2);
    s.stop();
  });

  it('keeps one read in flight at a time', async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    const fn = vi.fn(async () => {
      await gate;
      return new Response(JSON.stringify([row()]), { status: 200, headers: { 'Content-Type': 'application/json' } });
    });
    vi.stubGlobal('fetch', fn);
    const s = new RedfishStatus(new Api(() => {}), 'w1');
    s.start();
    void s.refresh();
    void s.refresh();
    await vi.advanceTimersByTimeAsync(statusRefreshMs);
    expect(fn).toHaveBeenCalledTimes(1);
    release();
    await vi.advanceTimersByTimeAsync(0);
    expect(s.byHost('h1')?.indicator).toBe('on');
    s.stop();
  });

  it('keeps the last rows when a read fails, and says so', async () => {
    fakeServer({ [path]: [{ status: 200, body: [row()] }, { status: 500, body: { error: 'Something went wrong on the server.' } }] });
    const s = new RedfishStatus(new Api(() => {}), 'w1');
    s.start();
    await vi.advanceTimersByTimeAsync(0);
    const loaded = s.loadedAt;
    await vi.advanceTimersByTimeAsync(statusRefreshMs);
    expect(s.error).toBe('Something went wrong on the server.');
    expect(s.byHost('h1')?.indicator).toBe('on');
    expect(s.loadedAt).toBe(loaded);
    s.stop();
  });

  it('keeps one timer when started twice', async () => {
    const server = fakeServer({ [path]: { status: 200, body: [row()] } });
    const s = new RedfishStatus(new Api(() => {}), 'w1');
    s.start();
    await vi.advanceTimersByTimeAsync(0);
    s.start();
    await vi.advanceTimersByTimeAsync(statusRefreshMs);
    // One read per start, then one tick: a second interval would add another.
    expect(reads(server.calls)).toBe(3);
    s.stop();
  });

  it('stops reading when stopped, and drops a read that answers late', async () => {
    const server = fakeServer({ [path]: { status: 200, body: [row()] } });
    const s = new RedfishStatus(new Api(() => {}), 'w1');
    s.start();
    s.stop();
    await vi.advanceTimersByTimeAsync(statusRefreshMs * 3);
    setHidden(true);
    setHidden(false);
    await vi.advanceTimersByTimeAsync(0);
    expect(reads(server.calls)).toBe(1);
    expect(s.byHost('h1')).toBeNull();
  });
});
