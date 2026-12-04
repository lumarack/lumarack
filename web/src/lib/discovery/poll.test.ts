import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { RunPoll, runPollMs } from './poll.svelte';

const path = '/api/workspaces/w1/discovery/runs/r1';
const body = (status: string, scanned: number) =>
  JSON.stringify({ id: 'r1', cidr: '10.0.1.0/24', status, total: 254, scanned, skipped: 0, found: 0, rows: [] });

/** A fetch whose answers the test releases one at a time. */
function server() {
  const pending: ((status: string, scanned: number) => void)[] = [];
  const paths: string[] = [];
  const fetchFn = vi.fn((p: string) => {
    paths.push(p);
    return new Promise<Response>((resolve) => {
      pending.push((status, scanned) =>
        resolve(new Response(body(status, scanned), { status: 200, headers: { 'Content-Type': 'application/json' } })),
      );
    });
  });
  return { api: new Api(() => {}, fetchFn as unknown as typeof fetch), pending, paths };
}

function setHidden(hidden: boolean) {
  Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden });
}

beforeEach(() => vi.useFakeTimers());
afterEach(() => {
  vi.useRealTimers();
  setHidden(false);
});

describe('run polling', () => {
  it('reads every 2 s, one read at a time, and stops when the run ends', async () => {
    const s = server();
    const poll = new RunPoll(s.api, 'w1', 'r1');
    poll.start();
    expect(s.paths).toEqual([path]);
    // The first read has not answered: ticks send nothing more.
    await vi.advanceTimersByTimeAsync(runPollMs * 3);
    expect(s.paths).toHaveLength(1);
    s.pending.shift()!('running', 10);
    await vi.advanceTimersByTimeAsync(0);
    expect(poll.run?.scanned).toBe(10);

    await vi.advanceTimersByTimeAsync(runPollMs);
    expect(s.paths).toHaveLength(2);
    s.pending.shift()!('done', 254);
    await vi.advanceTimersByTimeAsync(0);
    expect(poll.run?.status).toBe('done');
    await vi.advanceTimersByTimeAsync(runPollMs * 5);
    expect(s.paths).toHaveLength(2);
  });

  it('reads nothing while the page is hidden and reads once when it shows', async () => {
    const s = server();
    const poll = new RunPoll(s.api, 'w1', 'r1');
    poll.start();
    s.pending.shift()!('running', 1);
    await vi.advanceTimersByTimeAsync(0);
    setHidden(true);
    await vi.advanceTimersByTimeAsync(runPollMs * 5);
    expect(s.paths).toHaveLength(1);
    setHidden(false);
    document.dispatchEvent(new Event('visibilitychange'));
    expect(s.paths).toHaveLength(2);
    poll.stop();
  });

  it('drops an answer that arrives after stop', async () => {
    const s = server();
    const poll = new RunPoll(s.api, 'w1', 'r1');
    poll.start();
    poll.stop();
    s.pending.shift()!('running', 99);
    await vi.advanceTimersByTimeAsync(runPollMs * 2);
    expect(poll.run).toBeNull();
    expect(s.paths).toHaveLength(1);
  });

  it('stops for good when the run is gone or access is lost', async () => {
    const paths: string[] = [];
    const fetchFn = vi.fn(async (p: string) => {
      paths.push(p);
      return new Response(JSON.stringify({ error: 'You do not have permission to do this.' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' },
      });
    });
    const poll = new RunPoll(new Api(() => {}, fetchFn as unknown as typeof fetch), 'w1', 'r1');
    poll.start();
    await vi.advanceTimersByTimeAsync(runPollMs * 5);
    expect(paths).toHaveLength(1);
    expect(poll.error).toBe('You do not have permission to do this.');
  });
});
