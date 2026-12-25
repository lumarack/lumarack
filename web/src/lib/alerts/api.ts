// Typed calls for alerts and their channels (R0.17). Every answer is checked
// by shape and bounded; host names, folder names and details from hosts are
// only ever shown as text. A channel's secret is sent, never read back.
import type { Api, ApiResult } from '../api';
import { clean } from '../redfish/api';
import { isCount, isId, isObj, isStr, isTime, nameOf } from '../runs/api';
import { enc } from '../workspace/api';

export const kinds = ['reachable', 'unchecked', 'disk', 'memory', 'cpu', 'services', 'cron', 'security', 'restart', 'hardware', 'certificate'] as const;
export type Kind = (typeof kinds)[number];

/** The bounds of the number of a rule, as alerts.go has them; the others have 0. */
export const levels: Partial<Record<Kind, { least: number; most: number; first: number }>> = {
  disk: { least: 50, most: 99, first: 90 },
  memory: { least: 50, most: 99, first: 95 },
  cpu: { least: 50, most: 100, first: 95 },
  certificate: { least: 1, most: 90, first: 14 },
};

export interface Rule {
  on: boolean;
  level: number;
}
export type Rules = Record<Kind, Rule>;

export interface Change {
  enabled: boolean;
  rules: Rules;
  /** Minutes of the day in zone; -1 for none. */
  quietFrom: number;
  quietTo: number;
  zone: string;
}

export interface Target {
  hostId: string;
  folderId: string;
  name: string;
}

export interface Settings extends Change {
  owner: string;
  ownerIsYou: boolean;
  pausedReason: string;
  pausedSince: string;
  lastRound: string;
  targets: Target[];
  hosts: number;
  limit: boolean;
  everySeconds: number;
}

export interface Problem {
  kind: string;
  detail: string;
  since: string;
  until: string;
  hostId: string;
  hostName: string;
  endReason: string;
}

export const channelKinds = ['email', 'slack', 'teams', 'webhook'] as const;
export type ChannelKind = (typeof channelKinds)[number];

export interface Mail {
  host: string;
  port: number;
  implicit: boolean;
  username: string;
  from: string;
  to: string[];
}

export interface Channel {
  id: string;
  name: string;
  kind: ChannelKind;
  enabled: boolean;
  mail: Mail;
  server: string;
  internal: boolean;
  ca: string;
  hasSecret: boolean;
  lastOk: string;
  lastError: string;
  lastErrorAt: string;
}

export interface ChannelChange {
  name: string;
  kind: ChannelKind;
  enabled: boolean;
  mail: Mail;
  internal: boolean;
  ca: string;
  /** A password or a webhook's address; null keeps the one there is. */
  secret: string | null;
}

/** A constant word of the server: short snake case, '' for none. */
export const isWord = (v: unknown): v is string => isStr(v) && /^[a-z_]{0,40}$/.test(v);
/** A time, or '' when there is none. */
export const stampOf = (v: unknown): string => (isTime(v) ? v : '');
export const textOf = (v: unknown, max = 500): string => (isStr(v) ? clean(v, max) : '');

export function problemOf(v: unknown): Problem | null {
  if (!isObj(v) || !isWord(v.kind) || !isStr(v.detail) || !isWord(v.endReason ?? '')) return null;
  const hostId = v.hostId ?? '';
  if (hostId !== '' && !isId(hostId)) return null;
  return {
    kind: v.kind,
    detail: textOf(v.detail),
    since: stampOf(v.since),
    until: stampOf(v.until),
    hostId: hostId as string,
    hostName: nameOf(v.hostName),
    endReason: (v.endReason as string | undefined) ?? '',
  };
}

export function listOf<T>(v: unknown, max: number, item: (x: unknown) => T | null): T[] | null {
  if (!Array.isArray(v) || v.length > max) return null;
  const out = v.map(item);
  return out.every((x) => x !== null) ? (out as T[]) : null;
}

function rulesOf(v: unknown): Rules | null {
  if (!isObj(v)) return null;
  const out = {} as Rules;
  for (const k of kinds) {
    const r = v[k];
    if (!isObj(r) || typeof r.on !== 'boolean' || !isCount(r.level)) return null;
    out[k] = { on: r.on, level: r.level };
  }
  return out;
}

function targetOf(v: unknown): Target | null {
  if (!isObj(v) || !isStr(v.name)) return null;
  const hostId = v.hostId ?? '';
  const folderId = v.folderId ?? '';
  if ((hostId !== '' && !isId(hostId)) || (folderId !== '' && !isId(folderId)) || (hostId === '') === (folderId === '')) return null;
  return { hostId: hostId as string, folderId: folderId as string, name: nameOf(v.name) };
}

export function settingsOf(v: unknown): Settings | null {
  if (!isObj(v) || typeof v.enabled !== 'boolean' || !isWord(v.pausedReason ?? '')) return null;
  const rules = rulesOf(v.rules);
  const targets = listOf(v.targets, 2000, targetOf);
  const { quietFrom, quietTo } = v;
  const minute = (m: unknown): m is number => typeof m === 'number' && Number.isInteger(m) && m >= -1 && m < 1440;
  if (!rules || !targets || !minute(quietFrom) || !minute(quietTo) || !isCount(v.hosts)) return null;
  return {
    enabled: v.enabled,
    rules,
    quietFrom,
    quietTo,
    zone: textOf(v.zone, 64),
    owner: nameOf(v.owner),
    ownerIsYou: v.ownerIsYou === true,
    pausedReason: (v.pausedReason as string | undefined) ?? '',
    pausedSince: stampOf(v.pausedSince),
    lastRound: stampOf(v.lastRound),
    targets,
    hosts: v.hosts,
    limit: v.limit === true,
    everySeconds: isCount(v.everySeconds) ? v.everySeconds : 300,
  };
}

function mailOf(v: unknown): Mail | null {
  if (!isObj(v) || !Array.isArray(v.to) || v.to.length > 10 || !v.to.every(isStr)) return null;
  return {
    host: textOf(v.host, 253),
    port: isCount(v.port) && v.port <= 65535 ? v.port : 0,
    implicit: v.implicit === true,
    username: textOf(v.username, 254),
    from: textOf(v.from, 254),
    to: v.to.map((t) => textOf(t, 254)),
  };
}

export function channelOf(v: unknown): Channel | null {
  if (!isObj(v) || !isId(v.id) || !isStr(v.name) || !channelKinds.includes(v.kind as ChannelKind) || !isWord(v.lastError ?? '')) return null;
  const mail = mailOf(v.mail);
  if (!mail) return null;
  return {
    id: v.id,
    name: textOf(v.name, 64),
    kind: v.kind as ChannelKind,
    enabled: v.enabled === true,
    mail,
    server: textOf(v.server, 253),
    internal: v.internal === true,
    ca: isStr(v.ca) ? v.ca.slice(0, 32 << 10) : '',
    hasSecret: v.hasSecret === true,
    lastOk: stampOf(v.lastOk),
    lastError: (v.lastError as string | undefined) ?? '',
    lastErrorAt: stampOf(v.lastErrorAt),
  };
}

const base = (ws: string) => `/api/workspaces/${enc(ws)}`;

/** Reads an answer through parse; anything parse refuses is malformed. */
export async function read<T>(api: Api, path: string, parse: (v: unknown) => T | null, method: 'GET' | 'POST' | 'PUT' = 'GET', body?: unknown): Promise<ApiResult<T>> {
  const res = await api.send(method, path, body, (d: unknown): d is unknown => parse(d) !== null);
  return res.ok ? { ...res, data: parse(res.data)! } : res;
}

export const getAlerts = (api: Api, ws: string) => read(api, `${base(ws)}/alerts`, settingsOf);
export const saveAlerts = (api: Api, ws: string, c: Change) =>
  api.send('PUT', `${base(ws)}/alerts`, { enabled: c.enabled, rules: c.rules, quietFrom: c.quietFrom, quietTo: c.quietTo, zone: c.zone });
export const chooseTargets = (api: Api, ws: string, hosts: string[], folders: string[], add: boolean) =>
  api.send('POST', `${base(ws)}/alerts/targets`, { hosts, folders, add });
export const retryHost = (api: Api, ws: string, host: string) => api.send('POST', `${base(ws)}/alerts/hosts/${enc(host)}/retry`);
export const getProblems = (api: Api, ws: string) =>
  read(api, `${base(ws)}/alerts/problems`, (d) => (isObj(d) ? listOf(d.problems, 500, problemOf) : null));
export const listChannels = (api: Api, ws: string) =>
  read(api, `${base(ws)}/channels`, (d) => (isObj(d) ? listOf(d.channels, 100, channelOf) : null));
export const saveChannel = (api: Api, ws: string, id: string | null, c: ChannelChange) =>
  read(api, id ? `${base(ws)}/channels/${enc(id)}` : `${base(ws)}/channels`, channelOf, id ? 'PUT' : 'POST', c);
export const deleteChannel = (api: Api, ws: string, id: string) => api.send('DELETE', `${base(ws)}/channels/${enc(id)}`);
export const testChannel = (api: Api, ws: string, id: string) =>
  read(api, `${base(ws)}/channels/${enc(id)}/test`, (d) => (isObj(d) && typeof d.ok === 'boolean' && isWord(d.error) ? { ok: d.ok, error: d.error } : null), 'POST');
