// Typed calls for Run Command (T9.3b routes, T9.3c screen). Every answer
// is checked for the fields the page reads and bounded; host names,
// commands and output heads are only ever shown as text (T21, T66).
// Statuses and reasons come from fixed lists; anything else is malformed.
import type { Api, ApiResult } from '../api';
import { clean } from '../redfish/api';
import type { Environment } from '../types';
import { enc } from '../workspace/api';

/** Hosts a run holds at most (T9.3 Decision 5). */
export const maxHosts = 500;
/** Command text in bytes at most. */
export const maxCommandBytes = 8192;
/** The grid's head: 4 KiB of output on the server; characters kept here at most. */
export const maxHeadChars = 4096;
/** A host's whole output: 1 MiB plus the cut marker; the viewer reads at most this. */
export const maxOutputBytes = (1 << 20) + 4096;
/** Concurrency and the per-host timeout, as the server bounds them. */
export const concurrencyRange = [1, 32] as const;
export const timeoutRange = [5, 1800] as const;
export const defaultConcurrency = 8;
export const defaultTimeout = 60;

export const runStatuses = ['running', 'complete', 'cancelled', 'revoked', 'interrupted'] as const;
export type RunStatus = (typeof runStatuses)[number];
export const hostStatuses = ['pending', 'connecting', 'running', 'done', 'failed', 'timeout', 'cancelled', 'revoked', 'interrupted'] as const;
export type HostStatus = (typeof hostStatuses)[number];

/** Where a run's hosts come from; exactly one kind. */
export type Targets = { hostIds: string[] } | { smartFolderId: string } | { filter: unknown };

export interface Target {
  hostId: string;
  hostName: string;
  environment: Environment | null;
  address: string;
  port: number;
  /** Why the host cannot run; '' for a runnable host. */
  reason: string;
}

export interface Preview {
  previewId: string;
  expiresAt: string;
  hosts: Target[];
  skipped: Target[];
  prod: boolean;
  destructive: boolean;
  concurrency: number;
  timeoutSeconds: number;
  rerunOf: string;
}

export interface RunInfo {
  id: string;
  username: string;
  hostCount: number;
  concurrency: number;
  timeoutSeconds: number;
  confirmedEnvironment: boolean;
  confirmedDestructive: boolean;
  rerunOf: string | null;
  /** Started by a schedule of the user, not by hand. */
  scheduled: boolean;
  startedAt: string;
  endedAt: string | null;
  status: RunStatus;
  outputBytes: number;
}

export interface RunHost {
  seq: number;
  hostId: string;
  hostName: string;
  environment: Environment | null;
  status: HostStatus;
  reason: string;
  exitCode: number | null;
  startedAt: string | null;
  endedAt: string | null;
  outputBytes: number;
  outputTruncated: boolean;
  /** The start of the output as the server decoded it; shown escaped, never as HTML. */
  head: string;
  /** A runbook run's steps that started on the host (T10.2c); empty for a Run Command run. */
  steps: RunStep[];
}

/** One step of one host of a runbook run. */
export interface RunStep {
  index: number;
  /** done, failed, timeout, skipped, or running while the host runs. */
  status: string;
  reason: string;
  exitCode: number | null;
  startedAt: string | null;
  endedAt: string | null;
  durationMs: number;
  outputBytes: number;
  outputTruncated: boolean;
  /** Only from the host steps route; shown escaped, never as HTML. */
  head: string;
}

export interface RunbookStepName {
  index: number;
  /** Shown escaped: the admin wrote it. */
  name: string;
  kind: 'run' | 'copy';
}

/** A runbook run's steps by name; absent from a Run Command run. */
export interface RunbookInfo {
  id: string;
  name: string;
  revision: number;
  batchSize: number;
  maxFailPercent: number;
  steps: RunbookStepName[];
}

export interface RunDetail {
  run: RunInfo;
  command: string;
  hosts: RunHost[];
  runbook: RunbookInfo | null;
}

/** Steps a runbook has at most. */
export const maxSteps = 50;

type Obj = Record<string, unknown>;
export const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
export const isStr = (v: unknown): v is string => typeof v === 'string';
export const isCount = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v) && v >= 0;
const oneOf = <T extends string>(list: readonly T[], v: unknown): v is T => list.includes(v as T);
export const isId = (v: unknown): v is string => isStr(v) && /^[A-Za-z0-9_-]{1,64}$/.test(v);
export const isTime = (v: unknown): v is string => isStr(v) && !Number.isNaN(Date.parse(v));
const timeOrNull = (v: unknown): string | null => (isTime(v) ? v : null);
/** A constant reason code from the server: short snake case, '' for none. */
const isReason = (v: unknown): v is string => isStr(v) && /^[a-z_]{0,40}$/.test(v);
const envOf = (v: unknown): Environment | null => (v === 'prod' || v === 'staging' || v === 'lab' ? v : null);
/** Host names are clean on the server; cleaned and cut again for display. */
export const nameOf = (v: unknown): string => (isStr(v) ? clean(v, 128) : '');

function targetOf(v: unknown): Target | null {
  if (!isObj(v) || !isId(v.hostId) || !isStr(v.hostName)) return null;
  const reason = v.reason ?? '';
  if (!isReason(reason)) return null;
  return {
    hostId: v.hostId,
    hostName: nameOf(v.hostName),
    environment: envOf(v.environment),
    address: isStr(v.address) ? clean(v.address, 255) : '',
    port: isCount(v.port) && v.port <= 65535 ? v.port : 0,
    reason,
  };
}

export const targetsOf = (v: unknown): Target[] | null => {
  if (!Array.isArray(v) || v.length > maxHosts) return null;
  const out = v.map(targetOf);
  return out.every((t) => t !== null) ? (out as Target[]) : null;
};

export function previewOf(v: unknown): Preview | null {
  if (!isObj(v) || !isStr(v.previewId) || !/^[A-Za-z0-9_-]{16,128}$/.test(v.previewId) || !isTime(v.expiresAt)) return null;
  const hosts = targetsOf(v.hosts);
  const skipped = targetsOf(v.skipped);
  const o = isObj(v.options) ? v.options : {};
  if (!hosts || !skipped || !isCount(o.concurrency) || !isCount(o.timeoutSeconds)) return null;
  return {
    previewId: v.previewId,
    expiresAt: v.expiresAt,
    hosts,
    skipped,
    prod: v.prod === true,
    destructive: v.destructive === true,
    concurrency: o.concurrency,
    timeoutSeconds: o.timeoutSeconds,
    rerunOf: isId(o.rerunOf) ? o.rerunOf : '',
  };
}

export function runInfoOf(v: unknown): RunInfo | null {
  if (!isObj(v) || !isId(v.id) || !oneOf(runStatuses, v.status) || !isTime(v.startedAt)) return null;
  if (!isCount(v.hostCount) || !isCount(v.concurrency) || !isCount(v.outputBytes)) return null;
  return {
    id: v.id,
    username: nameOf(v.username),
    hostCount: v.hostCount,
    concurrency: v.concurrency,
    timeoutSeconds: typeof v.timeoutSeconds === 'number' && v.timeoutSeconds >= 0 ? v.timeoutSeconds : 0,
    confirmedEnvironment: v.confirmedEnvironment === true,
    confirmedDestructive: v.confirmedDestructive === true,
    rerunOf: isId(v.rerunOf) ? v.rerunOf : null,
    scheduled: v.scheduled === true,
    startedAt: v.startedAt,
    endedAt: timeOrNull(v.endedAt),
    status: v.status,
    outputBytes: v.outputBytes,
  };
}

const cutHead = (v: unknown) => (isStr(v) ? [...v].slice(0, maxHeadChars).join('') : '');

function runStepOf(v: unknown): RunStep | null {
  if (!isObj(v) || !isCount(v.index) || v.index >= maxSteps || !isStr(v.status) || !/^[a-z_]{1,20}$/.test(v.status) || !isReason(v.reason ?? '')) return null;
  const exit = v.exitCode;
  if (exit !== null && exit !== undefined && !(typeof exit === 'number' && Number.isInteger(exit))) return null;
  return {
    index: v.index,
    status: v.status,
    reason: (v.reason as string | undefined) ?? '',
    exitCode: typeof exit === 'number' ? exit : null,
    startedAt: timeOrNull(v.startedAt),
    endedAt: timeOrNull(v.endedAt),
    durationMs: isCount(v.durationMs) ? v.durationMs : 0,
    outputBytes: isCount(v.outputBytes) ? v.outputBytes : 0,
    outputTruncated: v.outputTruncated === true,
    head: cutHead(v.head),
  };
}

function stepsOf(v: unknown): RunStep[] | null {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v) || v.length > maxSteps) return null;
  const out = v.map(runStepOf);
  if (!out.every((s) => s !== null)) return null;
  // The index keys the grid's cells.
  return new Set(out.map((s) => s!.index)).size === out.length ? (out as RunStep[]) : null;
}

function runbookInfoOf(v: unknown): RunbookInfo | null {
  if (!isObj(v) || !isId(v.id) || !isCount(v.revision) || !Array.isArray(v.steps) || v.steps.length > maxSteps) return null;
  const steps: RunbookStepName[] = [];
  for (const s of v.steps) {
    if (!isObj(s) || !isCount(s.index) || s.index >= maxSteps || !isStr(s.name) || (s.kind !== 'run' && s.kind !== 'copy')) return null;
    steps.push({ index: s.index, name: [...s.name].slice(0, 256).join(''), kind: s.kind });
  }
  if (new Set(steps.map((s) => s.index)).size !== steps.length) return null;
  return {
    id: v.id,
    name: nameOf(v.name),
    revision: v.revision,
    batchSize: isCount(v.batchSize) ? v.batchSize : 0,
    maxFailPercent: isCount(v.maxFailPercent) ? v.maxFailPercent : 0,
    steps: steps.sort((a, b) => a.index - b.index),
  };
}

function runHostOf(v: unknown): RunHost | null {
  if (!isObj(v) || !isCount(v.seq) || !isId(v.hostId) || !oneOf(hostStatuses, v.status) || !isReason(v.reason ?? '')) return null;
  const exit = v.exitCode;
  if (exit !== null && exit !== undefined && !(typeof exit === 'number' && Number.isInteger(exit))) return null;
  const steps = stepsOf(v.steps);
  if (!steps) return null;
  return {
    steps,
    seq: v.seq,
    hostId: v.hostId,
    hostName: nameOf(v.hostName),
    environment: envOf(v.environment),
    status: v.status,
    reason: (v.reason as string | undefined) ?? '',
    exitCode: typeof exit === 'number' ? exit : null,
    startedAt: timeOrNull(v.startedAt),
    endedAt: timeOrNull(v.endedAt),
    outputBytes: isCount(v.outputBytes) ? v.outputBytes : 0,
    outputTruncated: v.outputTruncated === true,
    // Cut, never cleaned: the grid shows control characters as escapes.
    head: isStr(v.head) ? [...v.head].slice(0, maxHeadChars).join('') : '',
  };
}

export function runDetailOf(v: unknown): RunDetail | null {
  if (!isObj(v) || !isStr(v.command) || v.command.length > maxCommandBytes || !Array.isArray(v.hosts) || v.hosts.length > maxHosts) return null;
  const run = runInfoOf(v.run);
  const hosts = v.hosts.map(runHostOf);
  if (!run || !hosts.every((h) => h !== null)) return null;
  // Host IDs key the grid.
  if (new Set(hosts.map((h) => h!.hostId)).size !== hosts.length) return null;
  const runbook = v.runbook === undefined || v.runbook === null ? null : runbookInfoOf(v.runbook);
  if (v.runbook !== undefined && v.runbook !== null && !runbook) return null;
  return { run, command: v.command, hosts: hosts as RunHost[], runbook };
}

/** One host with each step's head, from the host steps route (runbook runs only). */
export interface HostSteps {
  host: RunHost;
  steps: RunStep[];
}

export function hostStepsOf(v: unknown): HostSteps | null {
  if (!isObj(v)) return null;
  const host = runHostOf(v.host);
  const steps = Array.isArray(v.steps) ? stepsOf(v.steps) : null;
  return host && steps ? { host, steps } : null;
}

function runListOf(v: unknown): RunInfo[] | null {
  if (!Array.isArray(v)) return null;
  const out = v.map(runInfoOf);
  if (!out.every((r) => r !== null)) return null;
  return new Set(out.map((r) => r!.id)).size === out.length ? (out as RunInfo[]) : null;
}

async function call<T>(api: Api, method: 'GET' | 'POST', path: string, body: unknown, of: (v: unknown) => T | null): Promise<ApiResult<T>> {
  const res = await api.send(method, path, body, (d): d is unknown => of(d) !== null);
  return res.ok ? { ...res, data: of(res.data)! } : res;
}

const base = (ws: string) => `/api/workspaces/${enc(ws)}/runs`;

export interface PreviewInput {
  command: string;
  targets: Targets;
  concurrency: number;
  timeoutSeconds: number;
  rerunOf?: string;
  /** The macro the command was expanded from (T9.5); the run's start event names it. */
  macro?: { id: string; revision: number };
}

export function preview(api: Api, ws: string, p: PreviewInput): Promise<ApiResult<Preview>> {
  const options: Obj = { concurrency: p.concurrency, timeoutSeconds: p.timeoutSeconds };
  if (p.rerunOf) options.rerunOf = p.rerunOf;
  if (p.macro) options.macro = { id: p.macro.id, revision: p.macro.revision };
  return call(api, 'POST', `${base(ws)}/preview`, { command: p.command, targets: p.targets, options }, previewOf);
}

/** Starts the previewed run; the server runs the command it stored, never one sent again. */
export function startRun(api: Api, ws: string, previewId: string, confirmEnvironment: string, confirmDestructive: boolean) {
  const body = { previewId, confirmEnvironment, confirmDestructive };
  return call(api, 'POST', base(ws), body, (d) => (isObj(d) && isId(d.id) ? d.id : null));
}

export function listRuns(api: Api, ws: string): Promise<ApiResult<RunInfo[]>> {
  return call(api, 'GET', base(ws), undefined, runListOf);
}

export function getRun(api: Api, ws: string, id: string): Promise<ApiResult<RunDetail>> {
  return call(api, 'GET', `${base(ws)}/${enc(id)}`, undefined, runDetailOf);
}

export function cancelRun(api: Api, ws: string, id: string) {
  return api.send<undefined>('POST', `${base(ws)}/${enc(id)}/cancel`, {});
}

/** A runbook run's host with its steps' heads; not audited, like the run itself. */
export function getHostSteps(api: Api, ws: string, run: string, host: string): Promise<ApiResult<HostSteps>> {
  return call(api, 'GET', `${base(ws)}/${enc(run)}/hosts/${enc(host)}/steps`, undefined, hostStepsOf);
}

/** The same-origin attachment of one step's whole output; every read is audited. */
export const stepOutputHref = (ws: string, run: string, host: string, step: number) =>
  `${base(ws)}/${enc(run)}/hosts/${enc(host)}/steps/${Math.trunc(step)}/output`;

/** One step's whole output as text, for the viewer; 409 while the host still runs. */
export function fetchStepOutput(api: Api, ws: string, run: string, host: string, step: number): Promise<ApiResult<string>> {
  return api.getText(stepOutputHref(ws, run, host, step), maxOutputBytes);
}

/** The same-origin attachment of one host's whole output; every read is audited. */
export const outputHref = (ws: string, run: string, host: string) => `${base(ws)}/${enc(run)}/hosts/${enc(host)}/output`;

/** One host's whole output as text, for the viewer; never rendered as HTML. */
export function fetchOutput(api: Api, ws: string, run: string, host: string): Promise<ApiResult<string>> {
  return api.getText(outputHref(ws, run, host), maxOutputBytes);
}
