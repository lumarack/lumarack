// Typed reads of the Redfish status cache (T5.1c1). The UI reads only this
// cache and never makes a BMC query happen (T5.1 Decision 8).
//
// Every string here came from a BMC. The server already bounds and cleans
// it (T5.1a); the client cleans it again (control and bidirectional
// formatting characters removed, length cut) and renders it only as text
// (T21, T5.2 Decision 5). A malformed row or item is dropped, never shown.
import type { Api, ApiResult } from '../api';
import type { Health, PowerState } from '../types';
import { enc } from '../workspace/api';

/** An endpoint's collection state (T5.1 item 9). */
export type CollectState =
  | 'unknown'
  | 'ok'
  | 'pin_unconfirmed'
  | 'pin_changed'
  | 'no_profile'
  | 'auth_failed'
  | 'no_redfish'
  | 'unreachable'
  | 'timeout'
  | 'invalid'
  | 'error';

const collectStates: readonly string[] = [
  'unknown',
  'ok',
  'pin_unconfirmed',
  'pin_changed',
  'no_profile',
  'auth_failed',
  'no_redfish',
  'unreachable',
  'timeout',
  'invalid',
  'error',
];

/** One BMC endpoint in the workspace's status list. */
export interface StatusRow {
  hostId: string;
  endpointId: string;
  state: CollectState;
  power: PowerState;
  health: Health;
  alerts: number;
  /** When the last good poll ran; null before the first. */
  collectedAt: Date | null;
  stale: boolean;
}

export interface Condition {
  severity: Health;
  messageId: string;
  message: string;
  timestamp: string;
}

export type Units = 'Cel' | 'RPM' | 'Percent' | '';

export interface Reading {
  name: string;
  /** Null when the BMC gave none, or one out of range. */
  value: number | null;
  units: Units;
  health: Health;
}

export interface System {
  id: string;
  power: PowerState;
  health: Health;
  healthRollup: Health;
  conditions: Condition[];
  /** Only for callers with power; absent when hidden or when the BMC offers none. */
  allowedResetTypes?: ResetType[];
}

export interface Chassis {
  id: string;
  health: Health;
  healthRollup: Health;
  conditions: Condition[];
  temperatures: Reading[];
  fans: Reading[];
}

export interface Snapshot {
  systems: System[];
  chassis: Chassis[];
  /** Items the server or this client dropped; links the server skipped. */
  dropped: number;
  skipped: number;
}

/** One endpoint's full cached status. */
export interface EndpointStatus {
  hostId: string;
  endpointId: string;
  state: CollectState;
  collectedAt: Date | null;
  stale: boolean;
  /** Null before a first good poll. */
  snapshot: Snapshot | null;
  /** The caller has power, but power actions and virtual media are off for the host (T219). */
  actionsOff: boolean;
}

/** The server's bounds on BMC strings (T5.1a item 2). */
export const maxName = 64;
export const maxMessage = 256;
/** The server's bounds on items per resource; anything past them is dropped here too. */
const maxSystems = 4;
const maxChassis = 4;
const maxTemperatures = 128;
const maxFans = 64;
const maxConditions = 32;
/** The workspace's BMC endpoints (inventory.MaxWorkspaceBMCEndpoints). */
const maxRows = 10_000;

/** The reset types Lumarack offers (T5.1 Decision 9), in the order the buttons show them. */
export type ResetType = 'On' | 'GracefulShutdown' | 'ForceOff' | 'GracefulRestart';
export const resetTypes: readonly ResetType[] = ['On', 'GracefulShutdown', 'ForceOff', 'GracefulRestart'];

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string';
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0;

// Controls (Cc), format characters (Cf: zero-width, bidirectional, soft
// hyphen, tags), line and paragraph separators, private use and unassigned
// code points, which could reorder, hide or disguise text around a BMC
// string.
const unsafeCategory = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Cn}]/u;

/** Invisible fillers and variation selectors that no category above covers, as code point ranges. */
const invisible: readonly [number, number][] = [
  [0x034f, 0x034f],
  [0x115f, 0x1160],
  [0x3164, 0x3164],
  [0xfe00, 0xfe0f],
  [0xffa0, 0xffa0],
  [0xe0100, 0xe01ef],
];

/** Whether ch is a character that could reorder, hide or disguise text around it. */
export const isUnsafe = (ch: string) => {
  if (unsafeCategory.test(ch)) return true;
  const cp = ch.codePointAt(0)!;
  return invisible.some(([lo, hi]) => cp >= lo && cp <= hi);
};

/** A BMC string made safe to show as text: unsafe characters dropped, at most max characters. */
export function clean(s: string, max: number): string {
  const out: string[] = [];
  for (const ch of s) {
    if (out.length >= max) break;
    if (!isUnsafe(ch)) out.push(ch);
  }
  return out.join('');
}

/** A BMC string field: cleaned, or null when it is not a string. */
function text(v: unknown, max: number): string | null {
  return isStr(v) ? clean(v, max) : null;
}

function powerOf(v: unknown): PowerState {
  switch (v) {
    case 'On':
      return 'on';
    case 'Off':
      return 'off';
    case 'PoweringOn':
      return 'poweringOn';
    case 'PoweringOff':
      return 'poweringOff';
    case 'Paused':
      return 'paused';
  }
  return 'unknown';
}

function healthOf(v: unknown): Health {
  switch (v) {
    case 'OK':
      return 'ok';
    case 'Warning':
      return 'warning';
    case 'Critical':
      return 'critical';
  }
  return 'unknown';
}

/** A state the client does not know reads as an error, never as ok. */
function stateOf(v: unknown): CollectState {
  return isStr(v) && collectStates.includes(v) ? (v as CollectState) : 'error';
}

/** A time the server sent, or null; an unreadable one reads as null. */
function timeOf(v: unknown): Date | null | undefined {
  if (v === null) return null;
  if (!isStr(v)) return undefined;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
}

function rowOf(v: unknown): StatusRow | null {
  if (!isObj(v) || !isStr(v.host_id) || !isStr(v.endpoint_id) || !isCount(v.alerts) || typeof v.stale !== 'boolean') return null;
  const at = timeOf(v.collected_at);
  if (at === undefined) return null;
  return {
    hostId: v.host_id,
    endpointId: v.endpoint_id,
    state: stateOf(v.state),
    power: powerOf(v.power),
    health: healthOf(v.health),
    alerts: v.alerts,
    collectedAt: at,
    stale: v.stale,
  };
}

/** Keeps at most max items that parse; returns them and how many were dropped. */
function itemsOf<T>(v: unknown, max: number, item: (x: unknown) => T | null): { items: T[]; dropped: number } | null {
  if (v === null || v === undefined) return { items: [], dropped: 0 };
  if (!Array.isArray(v)) return null;
  const items: T[] = [];
  for (const x of v.slice(0, max)) {
    const it = item(x);
    if (it !== null) items.push(it);
  }
  return { items, dropped: v.length - items.length };
}

function conditionOf(v: unknown): Condition | null {
  if (!isObj(v)) return null;
  const messageId = text(v.message_id, maxName);
  const message = text(v.message, maxMessage);
  const timestamp = text(v.timestamp, maxName);
  if (messageId === null || message === null || timestamp === null) return null;
  return { severity: healthOf(v.severity), messageId, message, timestamp };
}

const units: readonly string[] = ['Cel', 'RPM', 'Percent'];

function readingOf(v: unknown): Reading | null {
  if (!isObj(v)) return null;
  const name = text(v.name, maxName);
  if (name === null) return null;
  if (v.value !== null && !(typeof v.value === 'number' && Number.isFinite(v.value))) return null;
  return {
    name,
    value: v.value,
    units: isStr(v.units) && units.includes(v.units) ? (v.units as Units) : '',
    health: healthOf(v.health),
  };
}

function systemOf(v: unknown, dropped: { n: number }): System | null {
  if (!isObj(v)) return null;
  const id = text(v.id, maxName);
  const conditions = itemsOf(v.conditions, maxConditions, conditionOf);
  if (id === null || !conditions) return null;
  dropped.n += conditions.dropped;
  const s: System = {
    id,
    power: powerOf(v.power_state),
    health: healthOf(v.health),
    healthRollup: healthOf(v.health_rollup),
    conditions: conditions.items,
  };
  if (Array.isArray(v.allowed_reset_types)) {
    const offered = (v.allowed_reset_types as unknown[]).slice(0, 16);
    s.allowedResetTypes = resetTypes.filter((t) => offered.includes(t));
  }
  return s;
}

function chassisOf(v: unknown, dropped: { n: number }): Chassis | null {
  if (!isObj(v)) return null;
  const id = text(v.id, maxName);
  const conditions = itemsOf(v.conditions, maxConditions, conditionOf);
  const temperatures = itemsOf(v.temperatures, maxTemperatures, readingOf);
  const fans = itemsOf(v.fans, maxFans, readingOf);
  if (id === null || !conditions || !temperatures || !fans) return null;
  dropped.n += conditions.dropped + temperatures.dropped + fans.dropped;
  return {
    id,
    health: healthOf(v.health),
    healthRollup: healthOf(v.health_rollup),
    conditions: conditions.items,
    temperatures: temperatures.items,
    fans: fans.items,
  };
}

function snapshotOf(v: unknown): Snapshot | null {
  if (!isObj(v) || !isCount(v.dropped) || !isCount(v.skipped)) return null;
  const dropped = { n: v.dropped };
  const systems = itemsOf(v.systems, maxSystems, (x) => systemOf(x, dropped));
  const chassis = itemsOf(v.chassis, maxChassis, (x) => chassisOf(x, dropped));
  if (!systems || !chassis) return null;
  dropped.n += systems.dropped + chassis.dropped;
  return { systems: systems.items, chassis: chassis.items, dropped: dropped.n, skipped: v.skipped };
}

function endpointStatusOf(v: unknown): EndpointStatus | null {
  if (!isObj(v) || !isStr(v.host_id) || !isStr(v.endpoint_id) || typeof v.stale !== 'boolean') return null;
  const at = timeOf(v.collected_at);
  if (at === undefined) return null;
  let snapshot: Snapshot | null = null;
  if (v.snapshot !== null && v.snapshot !== undefined) {
    snapshot = snapshotOf(v.snapshot);
    if (!snapshot) return null;
  }
  return { hostId: v.host_id, endpointId: v.endpoint_id, state: stateOf(v.state), collectedAt: at, stale: v.stale, snapshot, actionsOff: v.actions_off === true };
}

const base = (ws: string) => `/api/workspaces/${enc(ws)}`;

/** The workspace's BMC endpoints with their cached status; malformed rows are dropped. */
export async function listStatus(api: Api, ws: string): Promise<ApiResult<StatusRow[]>> {
  const res = await api.send('GET', `${base(ws)}/redfish/status`, undefined, (d): d is unknown[] => Array.isArray(d));
  if (!res.ok) return res;
  const rows: StatusRow[] = [];
  for (const v of res.data.slice(0, maxRows)) {
    const r = rowOf(v);
    if (r) rows.push(r);
  }
  return { ...res, data: rows };
}

/** One endpoint's full cached status; a malformed answer is the malformed error. */
export async function getEndpointStatus(api: Api, ws: string, host: string, ep: string): Promise<ApiResult<EndpointStatus>> {
  const path = `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/redfish`;
  const res = await api.send('GET', path, undefined, (d): d is unknown => endpointStatusOf(d) !== null);
  return res.ok ? { ...res, data: endpointStatusOf(res.data)! } : res;
}

/**
 * Asks the server to reset one System (T5.1c2). Success means the BMC took
 * the reset, not that it finished; the cache shows the outcome later. The
 * server re-checks power and the BMC's allowed values on every call (T50).
 */
export async function power(
  api: Api,
  ws: string,
  host: string,
  ep: string,
  system: string,
  resetType: ResetType,
): Promise<ApiResult<unknown>> {
  const path = `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/redfish/power`;
  return api.send('POST', path, { system, reset_type: resetType });
}
