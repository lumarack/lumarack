// Typed calls for the discovery page (T5.3c). Scan results are hostile
// input (X4, T21, T30): the server cuts every device string to 64
// printable ASCII bytes, and this module cleans and cuts each one again.
// Type, vendor, status and outcome are taken from fixed lists only, and
// only the fields the page shows are kept.
import type { Api, ApiResult } from '../api';
import { clean } from '../redfish/api';
import { enc } from '../workspace/api';

/** Characters a device string keeps at most, as on the server. */
export const maxText = 64;
/** Rows a run holds at most (T5.3 Decision 3). */
export const maxRows = 1024;
/** Items one add sends at most (T5.3 Decision 7). */
export const maxAddItems = 256;

export interface Range {
  cidr: string;
  createdAt: string | null;
}

export const runStatuses = ['running', 'done', 'cancelled', 'timed_out', 'failed', 'interrupted'] as const;
export type RunStatus = (typeof runStatuses)[number];

export const deviceTypes = ['bmc', 'https', 'ssh', 'unknown'] as const;
export type DeviceType = (typeof deviceTypes)[number];

const vendors = ['dell', 'hpe', 'supermicro', 'redfish'] as const;
export type Vendor = (typeof vendors)[number];

const drivers = ['', 'idrac', 'ilo', 'supermicro', 'redfish'] as const;
const kinds = ['ssh', 'bmc', 'https'] as const;

export interface HttpAnswer {
  status: number;
  server: string;
  title: string;
}

export interface Row {
  address: string;
  type: DeviceType;
  vendor: Vendor | null;
  product: string;
  redfishVersion: string;
  ports: number[];
  sshBanner: string;
  https: HttpAnswer | null;
  http: HttpAnswer | null;
  ipmi: string;
  tls: { fingerprint: string; keyType: string; version: string; legacy: boolean } | null;
  suggest: { kind: (typeof kinds)[number]; port: number; driver: (typeof drivers)[number] } | null;
  inInventory: boolean;
}

export interface Run {
  id: string;
  cidr: string;
  status: RunStatus;
  startedAt: string | null;
  finishedAt: string | null;
  total: number;
  scanned: number;
  skipped: number;
  found: number;
  /** Only a single run's read carries rows. */
  rows: Row[];
}

export const outcomes = ['added', 'exists', 'name_taken', 'invalid', 'not_in_run', 'limit'] as const;
export type Outcome = (typeof outcomes)[number];

export interface AddResult {
  address: string;
  outcome: Outcome;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string';
const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0;
const oneOf = <T extends string>(list: readonly T[], v: unknown): v is T => list.includes(v as T);
/** An optional device string: cleaned and cut, '' when absent. */
const text = (v: unknown): string => (isStr(v) ? clean(v, maxText) : '');
const time = (v: unknown): string | null => (isStr(v) && !Number.isNaN(Date.parse(v)) ? v : null);
/** An address or CIDR as the server prints it: hex, digits, dots, colons and a slash. */
const isAddr = (v: unknown): v is string => isStr(v) && v.length <= 49 && /^[0-9a-fA-F.:/]+$/.test(v);

function httpOf(v: unknown): HttpAnswer | null {
  if (!isObj(v) || !isCount(v.status)) return null;
  return { status: v.status, server: text(v.server), title: text(v.title) };
}

function rowOf(v: unknown): Row | null {
  if (!isObj(v) || !isAddr(v.address) || !oneOf(deviceTypes, v.type)) return null;
  const rf = isObj(v.redfish) ? v.redfish : {};
  const tls = isObj(v.tls) ? v.tls : null;
  const s = isObj(v.suggest) ? v.suggest : null;
  const ports = Array.isArray(v.ports) ? v.ports.filter((p): p is number => isCount(p) && p <= 65535).slice(0, 8) : [];
  return {
    address: v.address,
    type: v.type,
    vendor: oneOf(vendors, v.vendor) ? v.vendor : null,
    product: text(rf.product),
    redfishVersion: text(rf.redfish_version),
    ports,
    sshBanner: text(v.ssh_banner),
    https: httpOf(v.https),
    http: httpOf(v.http),
    ipmi: text(v.ipmi),
    tls: tls
      ? { fingerprint: text(tls.fingerprint), keyType: text(tls.key_type), version: text(tls.version), legacy: tls.legacy === true }
      : null,
    suggest:
      s && oneOf(kinds, s.kind) && isCount(s.port) && oneOf(drivers, s.driver)
        ? { kind: s.kind, port: s.port, driver: s.driver }
        : null,
    inInventory: v.in_inventory === true,
  };
}

function runOf(v: unknown): Run | null {
  if (!isObj(v) || !isStr(v.id) || !/^[A-Za-z0-9-]{1,64}$/.test(v.id) || !isAddr(v.cidr) || !oneOf(runStatuses, v.status)) return null;
  if (![v.total, v.scanned, v.skipped, v.found].every(isCount)) return null;
  let rows: Row[] = [];
  if (v.rows !== undefined) {
    if (!Array.isArray(v.rows) || v.rows.length > maxRows) return null;
    // The first row per address only: addresses key the results table.
    const seen = new Set<string>();
    rows = v.rows.map(rowOf).filter((r): r is Row => r !== null && !seen.has(r.address) && !!seen.add(r.address));
  }
  return {
    id: v.id,
    cidr: v.cidr,
    status: v.status,
    startedAt: time(v.started_at),
    finishedAt: time(v.finished_at),
    total: v.total as number,
    scanned: v.scanned as number,
    skipped: v.skipped as number,
    found: v.found as number,
    rows,
  };
}

function rangeOf(v: unknown): Range | null {
  return isObj(v) && isAddr(v.cidr) ? { cidr: v.cidr, createdAt: time(v.created_at) } : null;
}

/** A validator for send() built from a mapper that answers null for a bad body. */
const by =
  <T>(of: (v: unknown) => T | null) =>
  (d: unknown): d is unknown =>
    of(d) !== null;
const listOf =
  <T>(of: (v: unknown) => T | null) =>
  (d: unknown): T[] | null => {
    if (!Array.isArray(d)) return null;
    const out = d.map(of);
    return out.every((x) => x !== null) ? (out as T[]) : null;
  };

async function call<T>(api: Api, method: 'GET' | 'POST' | 'DELETE', path: string, body: unknown, of: (v: unknown) => T | null) {
  const res = await api.send(method, path, body, by(of));
  return res.ok ? { ...res, data: of(res.data)! } : res;
}

const base = (ws: string) => `/api/workspaces/${enc(ws)}/discovery`;

export function listRanges(api: Api, ws: string): Promise<ApiResult<Range[]>> {
  return call(api, 'GET', `${base(ws)}/ranges`, undefined, listOf(rangeOf));
}

export function addRange(api: Api, ws: string, cidr: string): Promise<ApiResult<Range>> {
  return call(api, 'POST', `${base(ws)}/ranges`, { cidr }, rangeOf);
}

/** The CIDR goes path-escaped: 10.0.0.0%2F24. */
export function removeRange(api: Api, ws: string, cidr: string) {
  return api.send<undefined>('DELETE', `${base(ws)}/ranges/${enc(cidr)}`);
}

export function startRun(api: Api, ws: string, cidr: string): Promise<ApiResult<Run>> {
  return call(api, 'POST', `${base(ws)}/runs`, { cidr }, runOf);
}

/** A list that repeats a run ID is malformed: IDs key the past runs table. */
export function listRuns(api: Api, ws: string): Promise<ApiResult<Run[]>> {
  const of = (d: unknown) => {
    const list = listOf(runOf)(d);
    return list && new Set(list.map((r) => r.id)).size === list.length ? list : null;
  };
  return call(api, 'GET', `${base(ws)}/runs`, undefined, of);
}

export function getRun(api: Api, ws: string, id: string): Promise<ApiResult<Run>> {
  return call(api, 'GET', `${base(ws)}/runs/${enc(id)}`, undefined, runOf);
}

export function cancelRun(api: Api, ws: string, id: string) {
  return api.send<unknown>('POST', `${base(ws)}/runs/${enc(id)}/cancel`, {});
}

/** The add names a folder, addresses and names only; the server takes the rest from the run (T5.3 Decision 7). */
export function addHosts(
  api: Api,
  ws: string,
  run: string,
  folderId: string,
  items: { address: string; name: string }[],
): Promise<ApiResult<AddResult[]>> {
  const body = { folder_id: folderId, items: items.map(({ address, name }) => ({ address, name })) };
  const of = (d: unknown): AddResult[] | null => {
    if (!isObj(d) || !Array.isArray(d.results)) return null;
    const out = d.results.map((r) => (isObj(r) && isAddr(r.address) && oneOf(outcomes, r.outcome) ? { address: r.address, outcome: r.outcome } : null));
    return out.every((x) => x !== null) ? (out as AddResult[]) : null;
  };
  return call(api, 'POST', `${base(ws)}/runs/${enc(run)}/add`, body, of);
}
