// Typed calls for scheduled commands and runbooks (R0.17). Every answer is
// checked by shape and bounded; commands and host names are only ever shown
// as text.
import type { Api, ApiResult } from '../api';
import { isWord, listOf, read, stampOf, textOf } from '../alerts/api';
import { isCount, isId, isObj, isStr, isTime, maxCommandBytes, nameOf } from '../runs/api';
import { enc } from '../workspace/api';

export interface ScheduleHost {
  id: string;
  name: string;
  address: string;
  port: number;
}

export interface Entry {
  at: string;
  result: string;
  runId: string;
  hosts: number;
  bad: number;
}

export interface Schedule {
  id: string;
  name: string;
  owner: string;
  mine: boolean;
  kind: 'command' | 'runbook';
  command: string;
  params: Record<string, string>;
  runbookId: string;
  runbookName: string;
  revision: number;
  prod: boolean;
  destructive: boolean;
  cron: string;
  /** The date and time in its zone of one that runs a single time, such as 2026-12-30T04:00; else ''. */
  once: string;
  words: string;
  zone: string;
  notify: boolean;
  state: 'active' | 'paused' | 'stopped';
  reason: string;
  next: string;
  hosts: ScheduleHost[];
  last: Entry | null;
}

export interface Confirm {
  environment: string;
  destructive: boolean;
}

export interface Timing {
  previewId: string;
  name: string;
  cron: string;
  /** Instead of cron. */
  once: string;
  zone: string;
  notify: boolean;
  confirm: Confirm;
}

export interface Allowed {
  id: string;
  name: string;
}

function entryOf(v: unknown): Entry | null {
  if (!isObj(v) || !isWord(v.result) || !isCount(v.hosts) || !isCount(v.bad)) return null;
  const runId = v.runId ?? '';
  if (runId !== '' && !isId(runId)) return null;
  return { at: stampOf(v.at), result: v.result, runId: runId as string, hosts: v.hosts, bad: v.bad };
}

function hostOf(v: unknown): ScheduleHost | null {
  if (!isObj(v) || !isId(v.id) || !isStr(v.name) || !isStr(v.address) || !isCount(v.port)) return null;
  return { id: v.id, name: nameOf(v.name), address: textOf(v.address, 255), port: v.port <= 65535 ? v.port : 0 };
}

export function scheduleOf(v: unknown): Schedule | null {
  if (!isObj(v) || !isId(v.id) || !isStr(v.name) || !isStr(v.command) || !isStr(v.cron) || !isWord(v.reason)) return null;
  if (v.state !== 'active' && v.state !== 'paused' && v.state !== 'stopped') return null;
  if (v.kind !== 'command' && v.kind !== 'runbook') return null;
  const hosts = listOf(v.hosts, 500, hostOf);
  const last = v.last === null ? null : entryOf(v.last);
  if (!hosts || (v.last !== null && !last) || !isObj(v.params)) return null;
  const params = Object.entries(v.params);
  if (params.length > 50 || !params.every(([, p]) => isStr(p))) return null;
  return {
    id: v.id,
    name: textOf(v.name, 128),
    owner: nameOf(v.owner),
    mine: v.mine === true,
    kind: v.kind,
    command: v.command.slice(0, maxCommandBytes),
    params: Object.fromEntries(params) as Record<string, string>,
    runbookId: isId(v.runbookId) ? v.runbookId : '',
    runbookName: textOf(v.runbookName, 128),
    revision: isCount(v.revision) ? v.revision : 0,
    prod: v.prod === true,
    destructive: v.destructive === true,
    cron: textOf(v.cron, 200),
    once: isStr(v.once) && /^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(v.once) ? v.once : '',
    words: textOf(v.words, 300),
    zone: textOf(v.zone, 64),
    notify: v.notify === true,
    state: v.state,
    reason: v.reason,
    next: stampOf(v.next),
    hosts,
    last,
  };
}

const allowedOf = (v: unknown): Allowed | null => (isObj(v) && isId(v.id) && isStr(v.name) ? { id: v.id, name: nameOf(v.name) } : null);

const ws = (w: string) => `/api/workspaces/${enc(w)}`;
const one = (w: string, id: string) => `${ws(w)}/schedules/${enc(id)}`;

export const listSchedules = (api: Api, w: string) =>
  read(api, `${ws(w)}/schedules`, (d) => (isObj(d) ? listOf(d.schedules, 200, scheduleOf) : null));

export const getSchedule = (api: Api, w: string, id: string) =>
  read(api, one(w, id), (d) => {
    if (!isObj(d)) return null;
    const schedule = scheduleOf(d.schedule);
    const history = listOf(d.history, 200, entryOf);
    return schedule && history ? { schedule, history } : null;
  });

export const explain = (api: Api, w: string, time: { cron: string; once: string }, zone: string) =>
  read(
    api,
    `${ws(w)}/schedules/explain`,
    (d) => (isObj(d) && isStr(d.words) && Array.isArray(d.next) && d.next.length <= 10 && d.next.every(isTime) ? { words: textOf(d.words, 300), next: d.next as string[] } : null),
    'POST',
    { ...time, zone },
  );

/** The names of hosts a refusal named, for host_not_allowed. */
function refusedHosts(body: unknown): string[] {
  return isObj(body) && Array.isArray(body.hosts) ? body.hosts.slice(0, 500).filter(isStr).map(nameOf) : [];
}

export type Saved = ApiResult<unknown> & { hosts: string[] };

/** Creates a schedule, or changes the one named id. */
export async function saveSchedule(api: Api, w: string, id: string | null, t: Timing): Promise<Saved> {
  const res = await api.sendExplained(id ? one(w, id) : `${ws(w)}/schedules`, t, id ? 'PUT' : 'POST');
  if (res.ok) {
    const s = scheduleOf(res.data);
    if (!s) return { ok: false, kind: 'error', status: res.status, message: 'The server’s answer was not understood.', hosts: [] };
    return { ok: true, status: res.status, data: s, hosts: [] };
  }
  return { ...res, hosts: refusedHosts(res.body) };
}

export const pauseSchedule = (api: Api, w: string, id: string) => api.send('POST', `${one(w, id)}/pause`);
export const resumeSchedule = (api: Api, w: string, id: string, confirm: Confirm) => api.send('POST', `${one(w, id)}/resume`, { confirm });
export const runSchedule = (api: Api, w: string, id: string, confirm: Confirm) =>
  read(api, `${one(w, id)}/run`, (d) => (isObj(d) && isId(d.runId) ? d.runId : null), 'POST', { confirm });
export const deleteSchedule = (api: Api, w: string, id: string) => api.send('DELETE', one(w, id));
export const allowedHosts = (api: Api, w: string) =>
  read(api, `${ws(w)}/schedule-hosts`, (d) => (isObj(d) ? listOf(d.hosts, 10000, allowedOf) : null));
export const allowHosts = (api: Api, w: string, hosts: string[], allow: boolean) => api.send('POST', `${ws(w)}/schedule-hosts`, { hosts, allow });
