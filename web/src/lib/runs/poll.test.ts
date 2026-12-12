import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { host, runInfo } from './fixtures.test-util';
import { maxFailures, RunPoll, runPollMs } from './poll.svelte';

const path = '/api/workspaces/w1/runs/r1';

/** A fetch whose answers the test releases one at a time. */
function server() {
  const pending: ((status: string) => void)[] = [];
  const paths: string[] = [];
  const fetchFn = vi.fn((p: string) => {
    paths.push(p);
    return new Promise<Response>((resolve) => {
      pending.push((status) =>
        resolve(
          new Response(JSON.stringify({ run: runInfo({ status }), command: 'uptime', hosts: [host()] }), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          }),
        ),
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
    await vi.advanceTimersByTimeAsync(runPollMs * 3);
    expect(s.paths).toHaveLength(1);
    s.pending.shift()!('running');
    await vi.advanceTimersByTimeAsync(0);
    expect(poll.detail?.run.status).toBe('running');
    await vi.advanceTimersByTimeAsync(runPollMs);
    expect(s.paths).toHaveLength(2);
    s.pending.shift()!('complete');
    await vi.advanceTimersByTimeAsync(0);
    expect(poll.detail?.run.status).toBe('complete');
    await vi.advanceTimersByTimeAsync(runPollMs * 5);
    expect(s.paths).toHaveLength(2);
  });

  it('backs off after failed reads and stops after maxFailures (review L4)', async () => {
    const paths: string[] = [];
    const fetchFn = vi.fn(async (p: string) => {
      paths.push(p);
      return new Response(JSON.stringify({ error: 'down' }), { status: 503, headers: { 'Content-Type': 'application/json' } });
    });
    const poll = new RunPoll(new Api(() => {}, fetchFn as unknown as typeof fetch), 'w1', 'r1');
    poll.start();
    await vi.advanceTimersByTimeAsync(runPollMs);
    // After one failure the next read waits 4 s, not 2.
    expect(paths).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(10 * 60_000);
    expect(paths).toHaveLength(maxFailures);
    expect(poll.error).toBe('down');
  });

  it('reads nothing while the page is hidden and reads once when it shows', async () => {
    const s = server();
    const poll = new RunPoll(s.api, 'w1', 'r1');
    poll.start();
    s.pending.shift()!('running');
    await vi.advanceTimersByTimeAsync(0);
    setHidden(true);
    await vi.advanceTimersByTimeAsync(runPollMs * 5);
    expect(s.paths).toHaveLength(1);
    setHidden(false);
    document.dispatchEvent(new Event('visibilitychange'));
    expect(s.paths).toHaveLength(2);
    poll.stop();
  });
});
