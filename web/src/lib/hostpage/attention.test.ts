import { describe, expect, it } from 'vitest';
import type { Crontab, JobLine, Overview, Updates, Vitals } from '../servertools/api';
import { findings, unchecked } from './attention';

const vitals = (over: Partial<Vitals> = {}): Vitals => ({
  cpu: 1, cores: 4, load: '0 0 0', memTotal: 10, memUsed: 5, swapTotal: 0, swapUsed: 0, uptimeSeconds: 60, since: '', processes: [], failed: [],
  disks: [{ mount: '/', total: 10, used: 1, percent: 10 }], failedKnown: true, restart: 'no', restartFor: [], ...over,
});
const updates = (over: Partial<Updates> = {}): Updates => ({
  supported: true, manager: 'apt-get', packages: [], new: 0, removed: 0, listed: '2026-12-24T09:00:00Z', restart: 'no', restartFor: [], canInstall: true, broken: false,
  run: { state: '', kind: '', exit: -1, started: '', ended: '', error: '', packages: 0 }, ...over,
});
const job = (last: JobLine['last'], name = 'Dump'): JobLine => ({ index: 0, kind: 'job', raw: '', text: '', command: '/bin/dump', runs: [], warnings: [], name, last });
const tab = (...lines: JobLine[]) => ({ lines }) as unknown as Crontab;
const run = (state: 'started' | 'failed' | 'none' | 'unknown') => ({ state, at: '2026-12-24T02:30:00+01:00', exit: 1, since: '' });
const overview = { cron: { available: true, installed: true } } as Overview;
const pkg = (name: string, security: boolean) => ({ name, old: '1', new: '2', security, origin: '' });
const now = new Date('2026-12-24T10:00:00Z');

describe('needs attention', () => {
  it('names what is wrong, and where to look', () => {
    const list = findings(
      vitals({ failed: [{ name: 'backup.service' }] as Vitals['failed'], disks: [{ mount: '/', total: 1, used: 1, percent: 86 }, { mount: '/srv', total: 1, used: 1, percent: 97 }], restart: 'yes' }),
      updates({ packages: [pkg('a', true), pkg('b', true), pkg('c', false)], broken: true }),
      tab(job(run('failed')), job(run('started')), job(run('unknown'))),
    );
    expect(list.map((f) => [f.level, f.section])).toEqual([
      ['crit', 'services'], ['crit', 'cron'], ['warn', 'terminal'], ['crit', 'terminal'], ['crit', 'updates'], ['warn', 'updates'], ['warn', 'updates'],
    ]);
    expect(list[0].text).toBe('The service backup failed');
    expect(list[1].text).toContain('"Dump" failed');
    expect(list[5].text).toBe('2 security updates are waiting');
  });

  it('never takes silence for good news', () => {
    expect(findings(null, null, null)).toEqual([]);
    expect(unchecked(overview, null, null, null, now)).toHaveLength(4);
    expect(unchecked(overview, vitals(), updates(), tab(job(run('started'))), now)).toEqual([]);
    const some = unchecked(overview, vitals({ failedKnown: false, restart: 'unknown' }), updates({ listed: '2026-12-01T09:00:00Z', restart: 'unknown' }), tab(job(run('unknown'))), now).join('\n');
    for (const part of ['no systemd', 'was not refreshed', 'does not say', 'cannot see it']) expect(some).toContain(part);
    expect(unchecked(overview, vitals(), updates({ supported: false, manager: 'dnf' }), tab(), now)).toEqual(['Updates: dnf is not supported yet']);
  });
});
