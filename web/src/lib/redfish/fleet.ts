// The fleet status table's data (T5.2 Decision 3): the hosts of a folder's
// subtree, a smart folder or Unfiled, read once, joined with the status
// store's rows, then sorted and filtered on the client.
import { byHostName } from '../sort';
import type { Api, ApiResult } from '../api';
import type { BmcSummary, HostSummary } from '../types';
import { fleetLimit, listHosts, smartFolderHosts, subtreeHosts, type Host } from '../workspace/api';
import { indicatorRank, type Indicator } from './summary';

/** Where the table's hosts come from. */
export type FleetSource = { kind: 'folder'; id: string; name: string } | { kind: 'smart'; id: string; name: string } | { kind: 'unfiled' };

export const sourceName = (s: FleetSource) => (s.kind === 'unfiled' ? 'Unfiled' : s.name);

export interface FleetHosts {
  hosts: Host[];
  /** True when the place holds more than fleetLimit hosts and only the first are listed. */
  capped: boolean;
}

/** Reads the source's hosts: one request, at most fleetLimit, no paging. */
export async function loadFleet(api: Api, ws: string, s: FleetSource): Promise<ApiResult<FleetHosts>> {
  const res =
    s.kind === 'folder'
      ? await subtreeHosts(api, ws, s.id)
      : s.kind === 'smart'
        ? await smartFolderHosts(api, ws, s.id, null, fleetLimit)
        : await listHosts(api, ws, { unfiled: true }, null, fleetLimit);
  if (!res.ok) return res;
  return { ...res, data: { hosts: res.data.hosts.slice(0, fleetLimit), capped: res.data.next !== null || res.data.hosts.length > fleetLimit } };
}

export type SortKey = 'name' | 'power' | 'health' | 'alerts' | 'status' | 'lastPoll';
export type SortDir = 'ascending' | 'descending';
export interface Sort {
  key: SortKey;
  dir: SortDir;
}

/** Worst first: failing, critical, warning, stale, not collected, off, on. */
export const defaultSort: Sort = { key: 'status', dir: 'descending' };

/** The direction a column sorts in on its first click: worst first, names A to Z, oldest poll first. */
export const firstDir: Record<SortKey, SortDir> = {
  name: 'ascending',
  power: 'descending',
  health: 'descending',
  alerts: 'descending',
  status: 'descending',
  lastPoll: 'ascending',
};

const powerRank = { on: 0, poweringOn: 1, paused: 2, poweringOff: 3, off: 4, unknown: 5 } as const;
const healthRank = { ok: 0, unknown: 1, warning: 2, critical: 3 } as const;

/** A column's value, larger meaning worse (or later, for names and times). */
function value(b: BmcSummary, key: Exclude<SortKey, 'name'>): number {
  switch (key) {
    case 'power':
      return powerRank[b.power];
    case 'health':
      return healthRank[b.health];
    case 'alerts':
      return b.alerts;
    case 'status':
      return indicatorRank[b.indicator];
    case 'lastPoll':
      return b.collectedAt ? b.collectedAt.getTime() : -Infinity;
  }
}

const byName = (a: HostSummary, b: HostSummary) => byHostName(a.name, b.name) || a.id.localeCompare(b.id);

/** Sorts a copy; hosts without a BMC always come last, ties go by name. */
export function sortFleet(rows: readonly HostSummary[], sort: Sort): HostSummary[] {
  const sign = sort.dir === 'ascending' ? 1 : -1;
  return [...rows].sort((a, b) => {
    if (!a.bmc || !b.bmc) return a.bmc ? -1 : b.bmc ? 1 : byName(a, b);
    if (sort.key === 'name') return sign * byName(a, b);
    const va = value(a.bmc, sort.key);
    const vb = value(b.bmc, sort.key);
    return va === vb ? byName(a, b) : sign * (va < vb ? -1 : 1);
  });
}

const problems: readonly Indicator[] = ['failing', 'critical', 'warning', 'stale', 'off'];

/** Hosts whose name contains text (any case); with problemsOnly, those failing, warning, critical, stale or off. */
export function filterFleet(rows: readonly HostSummary[], text: string, problemsOnly: boolean): HostSummary[] {
  const t = text.trim().toLowerCase();
  return rows.filter(
    (r) => (!t || r.name.toLowerCase().includes(t)) && (!problemsOnly || (!!r.bmc && problems.includes(r.bmc.indicator))),
  );
}
