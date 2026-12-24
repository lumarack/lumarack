import { describe, expect, it } from 'vitest';
import { containerRank, serviceRank } from './servertools/order';
import { byText, nextSort, sorted } from './sort';

describe('sorting', () => {
  it('turns the same column around and starts another at its own direction', () => {
    expect(nextSort(null, 'cpu', false)).toEqual({ key: 'cpu', asc: false });
    expect(nextSort({ key: 'cpu', asc: false }, 'cpu', false)).toEqual({ key: 'cpu', asc: true });
    expect(nextSort({ key: 'cpu', asc: true }, 'name')).toEqual({ key: 'name', asc: true });
  });

  it('keeps the tie order in both directions', () => {
    const rows = ['b2', 'a1', 'a10', 'a2'];
    const first = (a: string, b: string) => byText(a[0], b[0]);
    expect(sorted(rows, first, true, byText)).toEqual(['a1', 'a2', 'a10', 'b2']);
    expect(sorted(rows, first, false, byText)).toEqual(['b2', 'a1', 'a2', 'a10']);
  });

  it('puts failed services first', () => {
    const states = ['inactive', 'active', 'failed', 'activating'];
    expect(states.toSorted((a, b) => serviceRank({ active: a }) - serviceRank({ active: b }))).toEqual(['failed', 'activating', 'active', 'inactive']);
  });

  it('puts containers that are restarting, dead, unhealthy or exited with an error before running ones', () => {
    const c = (state: 'running' | 'exited' | 'restarting' | 'dead', status: string) => ({ state, status });
    const all = [
      c('exited', 'Exited (0) 1 hour ago'),
      c('running', 'Up 2 days'),
      c('exited', 'Exited (137) 1 hour ago'),
      c('running', 'Up 2 days (unhealthy)'),
      c('dead', 'Dead'),
      c('restarting', 'Restarting (1) 5 seconds ago'),
    ];
    expect(all.toSorted((a, b) => containerRank(a) - containerRank(b)).map((x) => x.status)).toEqual([
      'Restarting (1) 5 seconds ago',
      'Dead',
      'Up 2 days (unhealthy)',
      'Exited (137) 1 hour ago',
      'Up 2 days',
      'Exited (0) 1 hour ago',
    ]);
  });
});
