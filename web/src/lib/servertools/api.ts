// The server tools routes (R0.15). Every string in an answer comes from a
// host: the screens show it as text only. Answers are checked by shape.
import { errorText, type Api, type ApiResult } from '../api';
import { enc } from '../workspace/api';

export interface ToolsTarget {
  workspace: string;
  hostId: string;
  endpointId: string;
}

export type ToolsMode = 'off' | 'view' | 'change';
export type DockerState = 'absent' | 'direct' | 'sudo' | 'denied' | 'down';
export type Reach = 'no' | 'own' | 'group' | 'all';

export interface Overview {
  policy: ToolsMode;
  mayChange: boolean;
  linux: boolean;
  user: string;
  root: 'root' | 'sudo' | 'none';
  docker: { state: DockerState; version: string; podman: boolean; rootless: boolean };
  systemd: { available: boolean; version: string; journal: Reach };
  cron: { available: boolean; installed: boolean };
  zone: string;
  zoneFixed: boolean;
  now: string;
  skewSeconds: number;
}

export type ContainerState = 'running' | 'paused' | 'restarting' | 'exited' | 'created' | 'dead' | 'unknown';
export interface Container {
  id: string;
  name: string;
  image: string;
  state: ContainerState;
  status: string;
  ports: string;
  created: string;
  project: string;
}

export interface LogLine {
  time: string;
  source?: string;
  text: string;
  priority: number;
}
export interface Log {
  lines: LogLine[];
  cut: boolean;
  next: string;
}

export interface Service {
  name: string;
  description: string;
  load: string;
  active: string;
  sub: string;
  enabled: string;
}
export interface ServiceStatus extends Service {
  names: string[];
  since: string;
  file: string;
  result: string;
  pid: number;
  tasks: number;
  restarts: number;
  exit: number;
  memory: number;
  triggeredBy: string;
  critical: string;
}

export interface JobRun {
  at: string;
  zone: string;
  note?: string;
}
export interface Warning {
  code: string;
  level: string;
  text: string;
}
export type LineKind = 'blank' | 'comment' | 'variable' | 'job' | 'off' | 'unknown';
export interface JobLine {
  index: number;
  kind: LineKind;
  /** The line byte for byte, which an edit names; text is what to show. */
  raw: string;
  text: string;
  spec?: string;
  user?: string;
  command?: string;
  input?: string;
  words?: string;
  runs: JobRun[];
  warnings: Warning[];
  problem?: string;
}
export interface Crontab {
  user: string;
  allowed: boolean;
  editable: boolean;
  lines: JobLine[];
  hash: string;
  previous: string | null;
  previousHash: string;
  zone: string;
  zoneFixed: boolean;
}
export interface SystemFile {
  path: string;
  readable: boolean;
  cut: boolean;
  lines: JobLine[];
}
export interface SystemCron {
  files: SystemFile[];
  scripts: string[];
  cut: boolean;
  zone: string;
}

export interface Confirm {
  environment: string;
  critical: boolean;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown): v is string => typeof v === 'string';
const bool = (v: unknown): v is boolean => typeof v === 'boolean';
const int = (v: unknown): v is number => Number.isInteger(v);
const strs = (o: Obj, ...keys: string[]) => keys.every((k) => str(o[k]));
const optional = (o: Obj, ...keys: string[]) => keys.every((k) => o[k] === undefined || str(o[k]));
const listOf = <T>(v: unknown, max: number, is: (x: unknown) => x is T): v is T[] => Array.isArray(v) && v.length <= max && v.every(is);
const oneOf = (v: unknown, ...known: string[]) => str(v) && known.includes(v);

const isMode = (v: unknown): v is ToolsMode => oneOf(v, 'off', 'view', 'change');
const isPolicy = (d: unknown): d is { mode: ToolsMode } => isObj(d) && isMode(d.mode);
const isOverview = (d: unknown): d is Overview =>
  isObj(d) &&
  isMode(d.policy) &&
  bool(d.mayChange) &&
  bool(d.linux) &&
  str(d.user) &&
  oneOf(d.root, 'root', 'sudo', 'none') &&
  isObj(d.docker) &&
  oneOf(d.docker.state, 'absent', 'direct', 'sudo', 'denied', 'down') &&
  str(d.docker.version) &&
  bool(d.docker.podman) &&
  bool(d.docker.rootless) &&
  isObj(d.systemd) &&
  bool(d.systemd.available) &&
  str(d.systemd.version) &&
  oneOf(d.systemd.journal, 'no', 'own', 'group', 'all') &&
  isObj(d.cron) &&
  bool(d.cron.available) &&
  bool(d.cron.installed) &&
  strs(d, 'zone', 'now') &&
  bool(d.zoneFixed) &&
  int(d.skewSeconds);

const isContainer = (v: unknown): v is Container =>
  isObj(v) &&
  strs(v, 'id', 'name', 'image', 'status', 'ports', 'created', 'project') &&
  oneOf(v.state, 'running', 'paused', 'restarting', 'exited', 'created', 'dead', 'unknown');
const isContainers = (d: unknown): d is { containers: Container[]; more: boolean } =>
  isObj(d) && listOf(d.containers, 500, isContainer) && bool(d.more);

const isLogLine = (v: unknown): v is LogLine => isObj(v) && strs(v, 'time', 'text') && optional(v, 'source') && int(v.priority);
// A journal message of several lines is several lines, so more than asked for.
const isLog = (d: unknown): d is Log => isObj(d) && listOf(d.lines, 500_000, isLogLine) && bool(d.cut) && str(d.next);

const isService = (v: unknown): v is Service => isObj(v) && strs(v, 'name', 'description', 'load', 'active', 'sub', 'enabled');
const isServices = (d: unknown): d is { services: Service[] } => isObj(d) && listOf(d.services, 20_000, isService);
const isStatus = (d: unknown): d is ServiceStatus =>
  isService(d) &&
  isObj(d) &&
  listOf((d as Obj).names, 40, str) &&
  strs(d as unknown as Obj, 'since', 'file', 'result', 'triggeredBy', 'critical') &&
  ['pid', 'tasks', 'restarts', 'exit', 'memory'].every((k) => typeof (d as unknown as Obj)[k] === 'number');

const isRun = (v: unknown): v is JobRun => isObj(v) && strs(v, 'at', 'zone') && optional(v, 'note');
const isWarning = (v: unknown): v is Warning => isObj(v) && strs(v, 'code', 'level', 'text');
export const isJobLine = (v: unknown): v is JobLine =>
  isObj(v) &&
  int(v.index) &&
  oneOf(v.kind, 'blank', 'comment', 'variable', 'job', 'off', 'unknown') &&
  strs(v, 'raw', 'text') &&
  optional(v, 'spec', 'user', 'command', 'input', 'words', 'problem') &&
  listOf(v.runs, 20, isRun) &&
  listOf(v.warnings, 20, isWarning);
const jobLines = (v: unknown) => listOf(v, 2000, isJobLine);
const isCrontab = (d: unknown): d is Crontab =>
  isObj(d) &&
  strs(d, 'user', 'hash', 'previousHash', 'zone') &&
  bool(d.allowed) &&
  bool(d.editable) &&
  bool(d.zoneFixed) &&
  (d.previous === null || str(d.previous)) &&
  jobLines(d.lines);
const isFile = (v: unknown): v is SystemFile => isObj(v) && str(v.path) && bool(v.readable) && bool(v.cut) && jobLines(v.lines);
const isSystemCron = (d: unknown): d is SystemCron =>
  isObj(d) && listOf(d.files, 200, isFile) && listOf(d.scripts, 500, str) && bool(d.cut) && str(d.zone);

const policyPath = (ws: string) => `/api/workspaces/${enc(ws)}/server-tools-policy`;
export const getToolsPolicy = (api: Api, ws: string) => api.send('GET', policyPath(ws), undefined, isPolicy);
export const setToolsPolicy = (api: Api, ws: string, mode: ToolsMode) => api.send('PUT', policyPath(ws), { mode }, isPolicy);

const base = (t: ToolsTarget) => `/api/workspaces/${enc(t.workspace)}/hosts/${enc(t.hostId)}/endpoints/${enc(t.endpointId)}/tools`;
const post = <T>(api: Api, t: ToolsTarget, path: string, body: object, is?: (d: unknown) => d is T) =>
  api.send<T>('POST', base(t) + path, body, is);

export const getOverview = (api: Api, t: ToolsTarget) => post(api, t, '', {}, isOverview);
export const listContainers = (api: Api, t: ToolsTarget) => post(api, t, '/containers', {}, isContainers);
export const containerLogs = (api: Api, t: ToolsTarget, q: { id: string; lines: number; after: string; search: string }) =>
  post(api, t, '/containers/logs', q, isLog);
export const changeContainer = (api: Api, t: ToolsTarget, id: string, name: string, action: string, confirm: Confirm) =>
  post<unknown>(api, t, '/containers/change', { id, name, action, confirm });
export const listServices = (api: Api, t: ToolsTarget) => post(api, t, '/services', {}, isServices);
export const serviceStatus = (api: Api, t: ToolsTarget, name: string) => post(api, t, '/services/status', { name }, isStatus);
export const changeService = (api: Api, t: ToolsTarget, name: string, action: string, confirm: Confirm) =>
  post<unknown>(api, t, '/services/change', { name, action, confirm });
export interface JournalQuery {
  unit: string;
  since?: string;
  until?: string;
  priority: number;
  lines: number;
  after: string;
  search: string;
}
export const readJournal = (api: Api, t: ToolsTarget, q: JournalQuery) => post(api, t, '/journal', q, isLog);
export const readCrontab = (api: Api, t: ToolsTarget) => post(api, t, '/cron', {}, isCrontab);
export const checkJob = (api: Api, t: ToolsTarget, line: string) => post(api, t, '/cron/check', { line }, isJobLine);
export interface CronEdit {
  hash: string;
  op: 'add' | 'replace' | 'remove' | 'off' | 'on';
  index: number;
  old: string;
  new: string;
}
export const editCrontab = (api: Api, t: ToolsTarget, edit: CronEdit, confirm: Confirm) =>
  post(api, t, '/cron/edit', { ...edit, confirm }, isCrontab);
export const undoCrontab = (api: Api, t: ToolsTarget, hash: string, previousHash: string, confirm: Confirm) =>
  post(api, t, '/cron/undo', { hash, previousHash, confirm }, isCrontab);
export const systemCron = (api: Api, t: ToolsTarget) => post(api, t, '/cron/system', {}, isSystemCron);

export const failureText = <T>(res: ApiResult<T>) => (res.ok ? '' : errorText(res));

/**
 * Whether a change may have happened although it failed: the server says it
 * does not know, its answer never came or is not understood, or something in
 * between gave up on it (a time limit or a proxy, which send no code).
 */
export const unknownOutcome = <T>(res: ApiResult<T>) =>
  !res.ok && (res.status === 0 || res.status < 300 || (res.kind === 'error' && (res.code === 'unknown' || (res.status >= 500 && !res.code))));
