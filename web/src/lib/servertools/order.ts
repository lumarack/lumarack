// What comes first in the server tools' tables: what needs a look.
import type { Container, Service } from './api';

/** Failed, then changing, then running, then stopped. */
export function serviceRank(s: Pick<Service, 'active'>): number {
  const ranks: Record<string, number> = { failed: 0, activating: 1, deactivating: 1, reloading: 1, active: 2, inactive: 3 };
  return ranks[s.active] ?? 4;
}

/** Restarting, dead, unhealthy and exited with an error come before running. */
export function containerRank(c: Pick<Container, 'state' | 'status'>): number {
  if (c.state === 'restarting') return 0;
  if (c.state === 'dead') return 1;
  if (c.status.includes('(unhealthy)')) return 2;
  if (c.state === 'exited') return /^Exited \((?!0\))\d+\)/.test(c.status) ? 3 : 6;
  return { running: 4, paused: 5, created: 7, unknown: 8 }[c.state];
}
