import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api } from '../api';
import { fakeServer } from '../fake-server.test-util';
import { getRun, listRuns, removeRange } from './api';

const base = '/api/workspaces/w1/discovery';
const run = (rows: unknown) => ({ id: 'r1', cidr: '10.0.1.0/24', status: 'done', total: 254, scanned: 254, skipped: 0, found: 1, rows });

afterEach(() => vi.unstubAllGlobals());

describe('discovery API', () => {
  it('keeps only enumerated types and vendors and cleans every device string', async () => {
    fakeServer({
      [`GET ${base}/runs/r1`]: {
        status: 200,
        body: run([
          {
            address: '10.0.1.5',
            type: 'bmc',
            vendor: '<b>Dell</b>',
            ports: [22, 443, 70000, 'x'],
            ssh_banner: '‮abc​\u0000def',
            https: { status: 200, title: 'x'.repeat(5000) },
            suggest: { kind: 'bmc', port: 443, driver: 'evil' },
            cookie: 'session=1',
            in_inventory: 'yes',
          },
          { address: 'javascript:alert(1)', type: 'bmc' },
          { address: '10.0.1.6', type: 'router' },
        ]),
      },
    });
    const res = await getRun(new Api(() => {}), 'w1', 'r1');
    if (!res.ok) throw new Error(res.message);
    expect(res.data.rows).toHaveLength(1);
    const r = res.data.rows[0];
    expect(r.vendor).toBeNull();
    expect(r.ports).toEqual([22, 443]);
    expect(r.sshBanner).toBe('abcdef');
    expect(r.https?.title).toHaveLength(64);
    expect(r.suggest).toBeNull();
    expect(r.inInventory).toBe(false);
    expect(r).not.toHaveProperty('cookie');
  });

  it('refuses a malformed run list and an unknown status', async () => {
    fakeServer({ [`GET ${base}/runs`]: { status: 200, body: [{ ...run(undefined), status: 'pwned' }] } });
    const res = await listRuns(new Api(() => {}), 'w1');
    expect(res.ok).toBe(false);
  });

  it('path-escapes the CIDR of a range to remove', async () => {
    const server = fakeServer({ [`DELETE ${base}/ranges/2001%3Adb8%3A%3A%2F32`]: { status: 204 } });
    const res = await removeRange(new Api(() => {}), 'w1', '2001:db8::/32');
    expect(res.ok).toBe(true);
    expect(server.calls).toHaveLength(1);
  });
});

describe('discovery API keys', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('keeps the first row per address and refuses a bad run ID or repeated IDs', async () => {
    const row = { address: '10.0.1.5', type: 'ssh' };
    fakeServer({
      [`GET ${base}/runs/r1`]: { status: 200, body: run([row, { ...row, type: 'bmc' }]) },
      [`GET ${base}/runs/r2`]: { status: 200, body: { ...run([]), id: '..' } },
      [`GET ${base}/runs`]: { status: 200, body: [run(undefined), run(undefined)] },
    });
    const api = new Api(() => {});
    const one = await getRun(api, 'w1', 'r1');
    expect(one.ok && one.data.rows.map((r) => r.type)).toEqual(['ssh']);
    expect((await getRun(api, 'w1', 'r2')).ok).toBe(false);
    expect((await listRuns(api, 'w1')).ok).toBe(false);
  });
});
