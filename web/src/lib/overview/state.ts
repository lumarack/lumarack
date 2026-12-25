// What the overview says of a host (R0.17). OK is said only of a chosen host
// whose last check that worked is fresh, without a reason, a problem or a bad
// answer. Old and missing answers are their own state.
import { byText, sorted, type Sort } from '../sort';
import { relativeTime } from '../time';
import type { Environment } from '../types';
import type { OverviewHost } from './api';

/** In the order the page starts with: what needs a look first. */
export const states = ['problem', 'failed', 'unsure', 'ok', 'unchecked'] as const;
export type State = (typeof states)[number];

export const stateNames: Record<State, string> = {
  problem: 'Problems',
  failed: 'Could not be checked',
  unsure: 'Not sure',
  ok: 'OK',
  unchecked: 'Not checked',
};

export function stateOf(h: OverviewHost): State {
  if (h.problems.length > 0) return 'problem';
  if (!h.chosen) return 'unchecked';
  if (h.reason !== '') return 'failed';
  if (h.stale || h.seen === '' || h.findings.some((f) => f.state === 'bad')) return 'unsure';
  return 'ok';
}

export const age = (at: string, now: string) => (at === '' ? '' : relativeTime(new Date(at), now ? new Date(now) : new Date()));

/** The state cell's words. */
export function stateText(h: OverviewHost, now: string): string {
  switch (stateOf(h)) {
    case 'problem':
      return `Problem (${h.problems.length})`;
    case 'failed':
      return 'Could not be checked';
    case 'unsure':
      if (h.seen === '') return 'No answer yet';
      if (h.stale) return `Old answer (${age(h.seen, now)})`;
      return 'Seen once, checking again';
    case 'ok': {
      const unknown = h.findings.filter((f) => f.state === 'unknown').length;
      return unknown ? `OK, ${unknown} not known` : 'OK';
    }
    case 'unchecked':
      return 'Not checked';
  }
}

export const hardwareText: Record<string, string> = { OK: 'OK', Warning: 'Warning', Critical: 'Critical' };

export type SortKey = 'name' | 'environment' | 'state' | 'problems' | 'checked' | 'hardware';

const envRank: Record<Environment, number> = { prod: 0, staging: 1, lab: 2 };
const rankOfEnv = (e: Environment | null) => (e ? envRank[e] : 3);
/** Worst first. */
const hardwareRank = (h: string) => (h === 'Critical' ? 0 : h === 'Warning' ? 1 : h === 'Unknown' ? 2 : h === 'OK' ? 3 : 4);
/** Problems first, then could not be checked, then old answers, then OK, then not checked. */
const stateRank = (h: OverviewHost) => states.indexOf(stateOf(h));
const time = (at: string) => (at ? Date.parse(at) : 0);

const compare: Record<SortKey, (a: OverviewHost, b: OverviewHost) => number> = {
  name: (a, b) => byText(a.name, b.name),
  environment: (a, b) => rankOfEnv(a.environment) - rankOfEnv(b.environment),
  state: (a, b) => stateRank(a) - stateRank(b),
  problems: (a, b) => a.problems.length - b.problems.length,
  checked: (a, b) => time(a.seen) - time(b.seen),
  hardware: (a, b) => hardwareRank(a.hardware) - hardwareRank(b.hardware),
};

export interface Filter {
  state: State | '';
  text: string;
  environment: Environment | 'none' | '';
}

export function shown(hosts: OverviewHost[], f: Filter, sort: Sort<SortKey>): OverviewHost[] {
  const text = f.text.trim().toLowerCase();
  const rows = hosts.filter(
    (h) =>
      (!f.state || stateOf(h) === f.state) &&
      (!text || h.name.toLowerCase().includes(text)) &&
      (!f.environment || (h.environment ?? 'none') === f.environment),
  );
  return sorted(rows, compare[sort.key], sort.asc, (a, b) => byText(a.name, b.name));
}
