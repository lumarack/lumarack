/** Risk level of a host, inherited from its folder. */
export type Environment = 'prod' | 'staging' | 'lab';

/** Status colours from the design system. */
export type Status = 'ok' | 'warn' | 'crit' | 'unknown';

/** Power state from the Redfish cache. */
export type PowerState = 'on' | 'off' | 'poweringOn' | 'poweringOff' | 'paused' | 'unknown';

/** Overall health from the Redfish cache. */
export type Health = 'ok' | 'warning' | 'critical' | 'unknown';

/** What a host row shows: resolved settings plus the latest Redfish cache entry. */
export interface HostSummary {
  name: string;
  address: string;
  environment: Environment;
  power: PowerState;
  health: Health;
  /** When the Redfish collector last polled the host; null if never. */
  polledAt: Date | null;
}
