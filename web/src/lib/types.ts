import type { CollectState } from './redfish/api';
import type { Indicator } from './redfish/summary';

/** Risk level of a host, inherited from its folder. */
export type Environment = 'prod' | 'staging' | 'lab';

/** Status colours from the design system. */
export type Status = 'ok' | 'warn' | 'crit' | 'unknown';

/** Power state from the Redfish cache. */
export type PowerState = 'on' | 'off' | 'poweringOn' | 'poweringOff' | 'paused' | 'unknown';

/** Overall health from the Redfish cache. */
export type Health = 'ok' | 'warning' | 'critical' | 'unknown';

/** A host's Redfish status in a table row: the worst of its BMC endpoints. */
export interface BmcSummary {
  /** The tree's indicator case for the worst endpoint. */
  indicator: Indicator;
  /** The worst endpoint's collection state. */
  state: CollectState;
  power: PowerState;
  health: Health;
  /** Active alerts over all the host's BMC endpoints. */
  alerts: number;
  /** When the worst endpoint's last good poll ran; null before the first. */
  collectedAt: Date | null;
  stale: boolean;
  /** How many BMC endpoints the status list holds for the host. */
  endpoints: number;
}

/** What a host row shows: resolved settings plus the latest Redfish cache entry. */
export interface HostSummary {
  /** The host's chosen and detected icons (host-icons.ts). */
  icon?: string;
  detectedIcon?: string;
  id: string;
  name: string;
  /** The resolved environment; null when no level sets one. */
  environment: Environment | null;
  /** Shown only when the consumer has one; the status list carries none. */
  address?: string;
  /** Null when the host has no BMC endpoint in the status list ("No BMC"). */
  bmc: BmcSummary | null;
}
