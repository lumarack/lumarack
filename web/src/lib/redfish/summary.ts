// Words and the worst-of summary for Redfish status, shared by the tree,
// the detail panel and (T5.2b) the fleet table. Colour never carries the
// meaning alone: every case has its own icon and words (T5.2 Decision 1).
import { relativeTime } from '../time';
import type { BmcSummary, Health, PowerState, Status } from '../types';
import type { CollectState, StatusRow } from './api';

export const powerWords: Record<PowerState, string> = {
  on: 'On',
  off: 'Off',
  poweringOn: 'Turning on',
  poweringOff: 'Turning off',
  paused: 'Paused',
  unknown: 'Unknown',
};

export const powerStatus: Record<PowerState, Status> = {
  on: 'ok',
  off: 'unknown',
  poweringOn: 'unknown',
  poweringOff: 'unknown',
  paused: 'warn',
  unknown: 'unknown',
};

export const healthWords: Record<Health, string> = {
  ok: 'Healthy',
  warning: 'Warning',
  critical: 'Critical',
  unknown: 'Unknown',
};

export const healthStatus: Record<Health, Status> = {
  ok: 'ok',
  warning: 'warn',
  critical: 'crit',
  unknown: 'unknown',
};

/** States in which polls fail: the BMC or its answer is the problem. */
const failing: readonly CollectState[] = ['auth_failed', 'unreachable', 'timeout', 'invalid', 'error', 'pin_changed'];

/** A collection state's badge colour: OK, failing, or neither yet. */
export function stateStatus(s: CollectState): Status {
  return s === 'ok' ? 'ok' : failing.includes(s) ? 'crit' : 'unknown';
}

/** A state in a few words, for the tree and the table. */
export const stateShort: Record<CollectState, string> = {
  unknown: 'not collected yet',
  ok: 'collected',
  pin_unconfirmed: 'certificate not confirmed',
  pin_changed: 'certificate changed',
  no_profile: 'no BMC credential profile',
  auth_failed: 'BMC refused the credential',
  no_redfish: 'no Redfish on this BMC',
  unreachable: 'BMC unreachable',
  timeout: 'BMC timed out',
  invalid: 'BMC answer invalid',
  error: 'collection error',
};

/** A state as a sentence with what to do about it, for the detail panel. */
export const stateHelp: Record<CollectState, string> = {
  unknown: 'Not collected yet. Status appears after the next poll.',
  ok: '',
  pin_unconfirmed: 'Not collected: the certificate is not confirmed. Confirm it above.',
  pin_changed: 'Not collected: the BMC showed another certificate. An admin must review it above.',
  no_profile: 'Not collected: the host has no BMC credential profile. An admin must assign one.',
  auth_failed: 'The BMC refused the credential. An admin must fix the host’s BMC credential profile.',
  no_redfish: 'This BMC does not serve Redfish. Lumarack checks again every few hours.',
  unreachable: 'The BMC could not be reached at the last poll.',
  timeout: 'The BMC did not answer in time at the last poll.',
  invalid: 'The BMC’s answer was invalid or over limits at the last poll.',
  error: 'The last poll failed.',
};

/** The tree's indicator cases, worst first (T5.2 Decision 1). */
export type Indicator = 'failing' | 'critical' | 'warning' | 'stale' | 'pending' | 'off' | 'on';

export const indicatorRank: Record<Indicator, number> = { failing: 7, critical: 6, warning: 5, stale: 4, pending: 3, off: 2, on: 1 };

export const indicatorStatus: Record<Indicator, Status> = {
  failing: 'crit',
  critical: 'crit',
  warning: 'warn',
  stale: 'unknown',
  pending: 'unknown',
  off: 'unknown',
  on: 'ok',
};

/** A host's status over its BMC endpoints: the worst one, in words. */
export interface HostStatus {
  indicator: Indicator;
  /** What a screen reader and a tooltip say, e.g. "power on, health warning, 1 alert". */
  text: string;
  /** How many of the host's BMC endpoints the status list holds. */
  endpoints: number;
}

function indicatorOf(r: StatusRow): Indicator {
  if (failing.includes(r.state)) return 'failing';
  if (r.state !== 'ok' || !r.collectedAt) return 'pending';
  if (r.health === 'critical') return 'critical';
  if (r.health === 'warning') return 'warning';
  if (r.stale) return 'stale';
  if (r.power === 'unknown') return 'pending';
  if (r.power === 'off' || r.power === 'poweringOff') return 'off';
  return 'on';
}

function textOf(r: StatusRow, ind: Indicator, now: Date): string {
  if (ind === 'failing') return `status unavailable: ${stateShort[r.state]}`;
  if (ind === 'pending' && (r.state !== 'ok' || !r.collectedAt)) return `status ${stateShort[r.state]}`;
  const parts = [`power ${powerWords[r.power].toLowerCase()}`];
  parts.push(r.health === 'ok' ? 'healthy' : `health ${healthWords[r.health].toLowerCase()}`);
  if (r.alerts > 0) parts.push(`${r.alerts} alert${r.alerts === 1 ? '' : 's'}`);
  if (r.stale && r.collectedAt) parts.push(`status from ${relativeTime(r.collectedAt, now)}`);
  return parts.join(', ');
}

function worstOf(rows: readonly StatusRow[]): { r: StatusRow; ind: Indicator } | null {
  let worst: { r: StatusRow; ind: Indicator } | null = null;
  for (const r of rows) {
    const ind = indicatorOf(r);
    if (!worst || indicatorRank[ind] > indicatorRank[worst.ind]) worst = { r, ind };
  }
  return worst;
}

/** A host's status for a table row: its worst endpoint, with alerts summed; null without any. */
export function bmcSummary(rows: readonly StatusRow[]): BmcSummary | null {
  const worst = worstOf(rows);
  if (!worst) return null;
  const { r, ind } = worst;
  const alerts = rows.reduce((n, x) => n + x.alerts, 0);
  return { indicator: ind, state: r.state, power: r.power, health: r.health, alerts, collectedAt: r.collectedAt, stale: r.stale, endpoints: rows.length };
}

/** The worst status over a host's BMC endpoint rows; null without any. */
export function hostStatus(rows: readonly StatusRow[], now: Date): HostStatus | null {
  const worst = worstOf(rows);
  if (!worst) return null;
  let text = textOf(worst.r, worst.ind, now);
  if (rows.length > 1) text += ` (worst of ${rows.length} BMCs)`;
  return { indicator: worst.ind, text, endpoints: rows.length };
}
