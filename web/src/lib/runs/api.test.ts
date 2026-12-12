import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { fakeServer } from '../fake-server.test-util';
import { preview, previewOf, runDetailOf, startRun } from './api';
import { host, runInfo } from './fixtures.test-util';

afterEach(() => vi.unstubAllGlobals());

describe('run parsing', () => {
  it('reads a run and keeps hostile heads as they are, for escaping at display', () => {
    const d = runDetailOf({ run: runInfo(), command: 'uptime', hosts: [host({ head: '\x1b[2J<script>' })] });
    expect(d?.hosts[0].head).toBe('\x1b[2J<script>');
    expect(d?.hosts[0].environment).toBe('prod');
  });

  it.each([
    ['an unknown run status', { run: runInfo({ status: 'exploded' }), command: 'x', hosts: [] }],
    ['an unknown host status', { run: runInfo(), command: 'x', hosts: [host({ status: 'weird' })] }],
    ['a free-text reason', { run: runInfo(), command: 'x', hosts: [host({ reason: 'Look <here>' })] }],
    ['a repeated host', { run: runInfo(), command: 'x', hosts: [host(), host()] }],
    ['a fractional exit code', { run: runInfo(), command: 'x', hosts: [host({ exitCode: 1.5 })] }],
    ['an ID with a slash', { run: runInfo({ id: '../x' }), command: 'x', hosts: [] }],
    ['a command over 8 KiB', { run: runInfo(), command: 'x'.repeat(8193), hosts: [] }],
  ])('refuses %s', (_, body) => {
    expect(runDetailOf(body)).toBeNull();
  });

  it('cuts a head to 4096 characters', () => {
    const d = runDetailOf({ run: runInfo(), command: 'x', hosts: [host({ head: 'y'.repeat(10_000) })] });
    expect(d?.hosts[0].head).toHaveLength(4096);
  });

  it('refuses a preview without an ID or with too many hosts', () => {
    const ok = { previewId: 'p'.repeat(43), expiresAt: '2026-12-12T10:10:00Z', hosts: [], skipped: [], options: { concurrency: 8, timeoutSeconds: 60 } };
    expect(previewOf(ok)).not.toBeNull();
    expect(previewOf({ ...ok, previewId: '' })).toBeNull();
    const many = Array.from({ length: 501 }, (_, i) => ({ hostId: `h${i}`, hostName: 'x', environment: '' }));
    expect(previewOf({ ...ok, hosts: many })).toBeNull();
  });
});

describe('run calls', () => {
  it('sends the preview and the start with the documented camelCase bodies', async () => {
    const pv = { previewId: 'p'.repeat(43), expiresAt: '2026-12-12T10:10:00Z', hosts: [], skipped: [], options: { concurrency: 4, timeoutSeconds: 30 } };
    const s = fakeServer({
      'POST /api/workspaces/w1/runs/preview': { status: 200, body: pv },
      'POST /api/workspaces/w1/runs': { status: 202, body: { id: 'r9' } },
    });
    const api = new Api(() => {});
    await preview(api, 'w1', { command: 'uptime', targets: { smartFolderId: 's1' }, concurrency: 4, timeoutSeconds: 30, rerunOf: 'r1' });
    expect(s.bodyOf('POST', '/api/workspaces/w1/runs/preview')).toEqual({
      command: 'uptime',
      targets: { smartFolderId: 's1' },
      options: { concurrency: 4, timeoutSeconds: 30, rerunOf: 'r1' },
    });
    const res = await startRun(api, 'w1', 'p'.repeat(43), 'prod', true);
    expect(res.ok && res.data).toBe('r9');
    expect(s.bodyOf('POST', '/api/workspaces/w1/runs')).toEqual({ previewId: 'p'.repeat(43), confirmEnvironment: 'prod', confirmDestructive: true });
  });
});
