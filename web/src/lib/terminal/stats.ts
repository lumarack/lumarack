// Host statistics for the bar under (or over) the terminals (T9.1). The
// server sends numbers only, computed from one fixed read-only command; the
// client checks every number again (finite, in range) and renders it only
// as text. Anything else shows as "unavailable".
//
// The bar's on/off switch and its top or bottom place are a per-device
// convenience, kept in localStorage next to the theme. They hold no
// workspace data, and the bar works when storage is unavailable.
import type { Health, PowerState } from '../types';

/** One sample; null is "unavailable". Sizes in KiB, rates in bytes per second. */
export interface HostStats {
  cpu: number | null;
  mem: { used: number; total: number } | null;
  swap: { used: number; total: number } | null;
  disk: { used: number; total: number } | null;
  load: [number, number, number] | null;
  uptime: number | null;
  rx: number | null;
  tx: number | null;
}

/** How many samples a pane keeps for its graphs, in memory only (R0.10). */
export const samples = 60;

/** "CPU over the last 12 samples: lowest 3%, highest 80%". */
export function historyText(what: string, values: (number | null)[], text: (v: number) => string): string {
  const known = values.filter((v) => v !== null);
  if (known.length === 0) return `${what}: no history yet`;
  const n = known.length;
  return `${what} over the last ${n} sample${n === 1 ? '' : 's'}: lowest ${text(Math.min(...known))}, highest ${text(Math.max(...known))}`;
}

/** Why there is no sample (sshx.StatsState); anything unknown is 'unavailable'. */
export type StatsState = 'unsupported' | 'unparsable' | 'refused' | 'disabled' | 'backoff' | 'limit' | 'error' | 'unavailable';

const states: readonly StatsState[] = ['unsupported', 'unparsable', 'refused', 'disabled', 'backoff', 'limit', 'error'];

/** States that end statistics for a terminal until it reconnects. */
export const finalStates: readonly StatsState[] = ['unsupported', 'unparsable', 'refused'];

export const stateTexts: Record<StatsState, string> = {
  unsupported: 'Live statistics are available for Linux hosts.',
  unparsable: 'This host’s statistics could not be read.',
  refused: 'The host refused the statistics command (session limit or restricted shell).',
  disabled: 'Host statistics are off for this host. A member who can edit it can turn them on in its settings.',
  backoff: 'Statistics stopped after failing for 5 minutes. Turn the bar off and on to try again.',
  limit: 'Too many statistics bars are running. Close some terminals and try again.',
  error: 'Statistics are unavailable right now.',
  unavailable: 'Statistics are unavailable.',
};

/** Bounds as the server checks them (sshx/stats.go). */
const maxKiB = 2 ** 50;
const maxRate = 2 ** 62;
const maxUptime = 2 ** 40;
const maxLoad = 1_000_000;

const num = (v: unknown, max: number): number | null =>
  typeof v === 'number' && Number.isFinite(v) && v >= 0 && v <= max ? v : null;

function pair(used: unknown, total: unknown): { used: number; total: number } | null {
  const u = num(used, maxKiB);
  const t = num(total, maxKiB);
  return u !== null && t !== null && u <= t ? { used: u, total: t } : null;
}

/** A stats message's sample or state; null when it is not a stats message at all. */
export function statsOf(m: Record<string, unknown>): { sample: HostStats } | { state: StatsState } | null {
  if (m.type !== 'stats') return null;
  if ('state' in m) {
    const s = m.state;
    return { state: typeof s === 'string' && (states as readonly string[]).includes(s) ? (s as StatsState) : 'unavailable' };
  }
  const l = m.load;
  const load =
    Array.isArray(l) && l.length === 3 && l.every((x) => num(x, maxLoad) !== null) ? (l as [number, number, number]) : null;
  return {
    sample: {
      cpu: num(m.cpu, 100),
      mem: pair(m.mem_used, m.mem_total),
      swap: pair(m.swap_used, m.swap_total),
      disk: pair(m.disk_used, m.disk_total),
      load,
      uptime: num(m.uptime, maxUptime),
      rx: num(m.rx, maxRate),
      tx: num(m.tx, maxRate),
    },
  };
}

const units = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'];

/** A size in KiB for people: "7.8 GiB". */
export function sizeText(kib: number): string {
  let v = kib;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

/** A rate in bytes per second: "1.2 MiB/s". */
export function rateText(bps: number): string {
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  return `${sizeText(bps / 1024)}/s`;
}

/** A share of a total as a whole percent. */
export function percent(p: { used: number; total: number }): number {
  return p.total > 0 ? Math.round((100 * p.used) / p.total) : 0;
}

/** An uptime in seconds: "3 d 4 h", "4 h 12 min", "12 min". */
export function uptimeText(s: number): string {
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d} d ${h} h`;
  if (h > 0) return `${h} h ${m} min`;
  return `${m} min`;
}

export type Place = 'top' | 'bottom';

export interface BarPrefs {
  on: boolean;
  place: Place;
}

export const barKey = 'lumarack-stats-bar';
export const defaultPrefs: BarPrefs = { on: true, place: 'bottom' };

/** The stored choice, or the default when storage is unavailable or holds anything else. */
export function loadPrefs(storage: Pick<Storage, 'getItem'> | null = safeStorage()): BarPrefs {
  try {
    const raw = storage?.getItem(barKey);
    if (!raw || raw.length > 100) return { ...defaultPrefs };
    const v: unknown = JSON.parse(raw);
    if (v && typeof v === 'object') {
      const o = v as Record<string, unknown>;
      return {
        on: typeof o.on === 'boolean' ? o.on : defaultPrefs.on,
        place: o.place === 'top' || o.place === 'bottom' ? o.place : defaultPrefs.place,
      };
    }
  } catch {
    // Unreadable: the default.
  }
  return { ...defaultPrefs };
}

/** Remembers the choice; without storage it lasts for this page only. */
export function savePrefs(p: BarPrefs, storage: Pick<Storage, 'setItem'> | null = safeStorage()) {
  try {
    storage?.setItem(barKey, JSON.stringify({ on: p.on, place: p.place }));
  } catch {
    // Kept for this page only.
  }
}

function safeStorage(): Storage | null {
  try {
    return typeof localStorage === 'undefined' ? null : localStorage;
  } catch {
    return null;
  }
}

/** The statistics the bar can show (R0.12), in the order it shows them. */
export const statKeys = ['cpu', 'memory', 'swap', 'disk', 'load', 'uptime', 'network', 'hardware'] as const;
export type StatKey = (typeof statKeys)[number];

export const statNames: Record<StatKey, string> = {
  cpu: 'CPU',
  memory: 'Memory',
  swap: 'Swap',
  disk: 'Disk',
  load: 'Load',
  uptime: 'Uptime',
  network: 'Network',
  hardware: 'Hardware',
};

export type Level = 'ok' | 'warn' | 'crit';

/** From these percentages a share is high, then critical. Swap in use matters sooner. */
const limits = { cpu: [80, 90], memory: [80, 90], swap: [50, 80], disk: [80, 90] } as const;

export function levelOf(key: keyof typeof limits, pct: number): Level {
  const [warn, crit] = limits[key];
  return pct >= crit ? 'crit' : pct >= warn ? 'warn' : 'ok';
}

export const levelWords = { warn: 'High', crit: 'Critical' } as const;

/**
 * Which statistics the user left out. Kept per device in localStorage: the
 * server's stored settings take no key it does not know. What is kept are the
 * hidden ones, so a new statistic shows by default.
 */
export const hiddenKey = 'lumarack-stats-hidden';

export function loadHidden(storage: Pick<Storage, 'getItem'> | null = safeStorage()): StatKey[] {
  try {
    const raw = storage?.getItem(hiddenKey);
    if (!raw || raw.length > 200) return [];
    const v: unknown = JSON.parse(raw);
    return Array.isArray(v) ? statKeys.filter((k) => v.includes(k)) : [];
  } catch {
    return [];
  }
}

export function saveHidden(hidden: StatKey[], storage: Pick<Storage, 'setItem'> | null = safeStorage()) {
  try {
    storage?.setItem(hiddenKey, JSON.stringify(hidden));
  } catch {
    // Kept for this page only.
  }
}

/** The hardware chip: power, health and the hottest temperature from the Redfish cache. */
export interface Hardware {
  power: PowerState;
  health: Health;
  /** Degrees Celsius, null when no reading. */
  hottest: number | null;
  collectedAt: Date | null;
}
