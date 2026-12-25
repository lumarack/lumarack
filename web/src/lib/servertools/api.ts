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
  system: string;
  kernel: string;
  /** The package manager's command, or 'none'. */
  packages: string;
  sudo: SudoState;
}

/** Why sudo cannot be turned on; '' when it can (or is on). */
export type SudoBlocked = '' | 'not_needed' | 'not_installed' | 'not_allowed' | 'forbidden' | 'wait';
export interface SudoState {
  /** Until the server forgets the password; 0 while sudo is off. */
  seconds: number;
  blocked: SudoBlocked;
  waitSeconds: number;
  /** The caller may allow sudo for the host. */
  mayAllow: boolean;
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
/** Cron says that it started a job, seldom how it ended: there is no 'ok'. */
export interface LastRun {
  state: 'started' | 'failed' | 'none' | 'unknown';
  at: string;
  exit: number;
  since: string;
}
export type LineKind = 'blank' | 'comment' | 'name' | 'variable' | 'job' | 'off' | 'unknown';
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
  /** The job's name, from the comment above it. */
  name?: string;
  last?: LastRun;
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
  /** The host's name, typed, on a prod host. */
  host: string;
  critical: boolean;
}

export interface Disk {
  mount: string;
  total: number;
  used: number;
  percent: number;
}
export interface Process {
  pid: number;
  name: string;
  user: string;
  cpu: number;
  memory: number;
}
export type Restart = 'yes' | 'no' | 'unknown';
/** One reading of the host. What it did not say is -1 or ''. */
export interface Vitals {
  cpu: number;
  cores: number;
  load: string;
  memTotal: number;
  memUsed: number;
  swapTotal: number;
  swapUsed: number;
  uptimeSeconds: number;
  since: string;
  disks: Disk[];
  processes: Process[];
  failed: Service[];
  failedKnown: boolean;
  restart: Restart;
  restartFor: string[];
}

export interface LogFile {
  path: string;
  size: number;
  changed: string;
  readable: boolean;
  kind: 'text' | 'compressed' | 'binary';
}
export interface LogFiles {
  files: LogFile[];
  /** Folders that could not be looked into. */
  hidden: number;
  cut: boolean;
}

export interface Package {
  name: string;
  /** The installed version; '' for a new package. */
  old: string;
  /** The version to come; '' for one that is removed. */
  new: string;
  security: boolean;
  origin: string;
}
export interface UpdateRun {
  state: '' | 'running' | 'done' | 'failed';
  kind: string;
  exit: number;
  started: string;
  ended: string;
  error: string;
  packages: number;
  /** The package manager updated itself first: more is waiting. */
  again?: boolean;
}
/** The answer to one question of the security check. */
export interface SecurityResult {
  id: string;
  state: 'ok' | 'problem' | 'unknown';
  detail: string;
  why: string;
}
export interface SecurityReport {
  at: string;
  system: string;
  asRoot: boolean;
  results: SecurityResult[];
}
export interface Updates {
  supported: boolean;
  manager: string;
  /** Single packages, patches, or only everything at once. */
  mode?: 'packages' | 'patches' | 'full' | '';
  /** The host works out what an installation changes only as root. */
  rootPlan?: boolean;
  /** The list could be read, and says which updates are for security. */
  known?: boolean;
  hasSecurity?: boolean;
  /** New versions of configuration files beside the admin's, to compare by hand. */
  configFiles?: string[];
  packages: Package[];
  new: number;
  removed: number;
  listed: string;
  restart: Restart;
  restartFor: string[];
  canInstall: boolean;
  broken: boolean;
  run: UpdateRun;
}
export interface Plan {
  packages: Package[];
  /** '' when apt cannot install the choice by itself; conflicts says why. */
  hash: string;
  conflicts: string[];
}
export interface SudoHost {
  id: string;
  name: string;
  allowedAt: string;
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
  int(d.skewSeconds) &&
  strs(d, 'system', 'kernel', 'packages') &&
  isObj(d.sudo) &&
  int(d.sudo.seconds) &&
  int(d.sudo.waitSeconds) &&
  bool(d.sudo.mayAllow) &&
  oneOf(d.sudo.blocked, '', 'not_needed', 'not_installed', 'not_allowed', 'forbidden', 'wait');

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
const isLast = (v: unknown): v is LastRun =>
  isObj(v) && oneOf(v.state, 'started', 'failed', 'none', 'unknown') && strs(v, 'at', 'since') && int(v.exit);
export const isJobLine = (v: unknown): v is JobLine =>
  isObj(v) &&
  int(v.index) &&
  oneOf(v.kind, 'blank', 'comment', 'name', 'variable', 'job', 'off', 'unknown') &&
  strs(v, 'raw', 'text') &&
  optional(v, 'spec', 'user', 'command', 'input', 'words', 'problem', 'name') &&
  (v.last === undefined || isLast(v.last)) &&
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

const num = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);
const nums = (o: Obj, ...keys: string[]) => keys.every((k) => num(o[k]));
const isRestart = (v: unknown): v is Restart => oneOf(v, 'yes', 'no', 'unknown');
const isDisk = (v: unknown): v is Disk => isObj(v) && str(v.mount) && nums(v, 'total', 'used', 'percent');
const isProcess = (v: unknown): v is Process => isObj(v) && strs(v, 'name', 'user') && nums(v, 'pid', 'cpu', 'memory');
const isVitals = (d: unknown): d is Vitals =>
  isObj(d) &&
  nums(d, 'cpu', 'cores', 'memTotal', 'memUsed', 'swapTotal', 'swapUsed', 'uptimeSeconds') &&
  strs(d, 'load', 'since') &&
  listOf(d.disks, 100, isDisk) &&
  listOf(d.processes, 50, isProcess) &&
  listOf(d.failed, 500, isService) &&
  bool(d.failedKnown) &&
  isRestart(d.restart) &&
  listOf(d.restartFor, 100, str);
const isLogFile = (v: unknown): v is LogFile =>
  isObj(v) && strs(v, 'path', 'changed') && num(v.size) && bool(v.readable) && oneOf(v.kind, 'text', 'compressed', 'binary');
const isLogFiles = (d: unknown): d is LogFiles => isObj(d) && listOf(d.files, 1000, isLogFile) && int(d.hidden) && bool(d.cut);
const isPackage = (v: unknown): v is Package => isObj(v) && strs(v, 'name', 'old', 'new', 'origin') && bool(v.security);
const isRunState = (v: unknown): v is UpdateRun =>
  isObj(v) && oneOf(v.state, '', 'running', 'done', 'failed') && strs(v, 'kind', 'started', 'ended', 'error') && nums(v, 'exit', 'packages');
const isUpdates = (d: unknown): d is Updates =>
  isObj(d) &&
  bool(d.supported) &&
  (d.mode === undefined || oneOf(d.mode, '', 'packages', 'patches', 'full')) &&
  (d.configFiles === undefined || listOf(d.configFiles, 50, str)) &&
  strs(d, 'manager', 'listed') &&
  listOf(d.packages, 2000, isPackage) &&
  nums(d, 'new', 'removed') &&
  isRestart(d.restart) &&
  listOf(d.restartFor, 100, str) &&
  bool(d.canInstall) &&
  bool(d.broken) &&
  isRunState(d.run);
const isSecurityResult = (v: unknown): v is SecurityResult => isObj(v) && strs(v, 'id', 'detail', 'why') && oneOf(v.state, 'ok', 'problem', 'unknown');
const isSecurity = (d: unknown): d is SecurityReport => isObj(d) && strs(d, 'at', 'system') && bool(d.asRoot) && listOf(d.results, 100, isSecurityResult);
const isPlan = (d: unknown): d is Plan => isObj(d) && listOf(d.packages, 2000, isPackage) && str(d.hash) && listOf(d.conflicts, 50, str);
const isSudoHosts = (d: unknown): d is { hosts: SudoHost[] } =>
  isObj(d) && listOf(d.hosts, 10_000, (v): v is SudoHost => isObj(v) && strs(v, 'id', 'name', 'allowedAt'));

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
export type JournalSource = '' | 'kernel' | 'ssh' | 'cron';
export interface JournalQuery {
  source: JournalSource;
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
  /** The job's new name; '' takes it away, and without it the name stays. */
  name?: string;
}
export const editCrontab = (api: Api, t: ToolsTarget, edit: CronEdit, confirm: Confirm) =>
  post(api, t, '/cron/edit', { ...edit, confirm }, isCrontab);
export const undoCrontab = (api: Api, t: ToolsTarget, hash: string, previousHash: string, confirm: Confirm) =>
  post(api, t, '/cron/undo', { hash, previousHash, confirm }, isCrontab);
export const systemCron = (api: Api, t: ToolsTarget) => post(api, t, '/cron/system', {}, isSystemCron);

export const readVitals = (api: Api, t: ToolsTarget) => post(api, t, '/vitals', {}, isVitals);
export const listLogFiles = (api: Api, t: ToolsTarget) => post(api, t, '/files', {}, isLogFiles);
export const readLogFile = (api: Api, t: ToolsTarget, q: { path: string; lines: number; after: string; search: string }) =>
  post(api, t, '/files/read', q, isLog);
export const checkSecurity = (api: Api, t: ToolsTarget) => post(api, t, '/security', {}, isSecurity);
/** fresh asks the servers of a rolling system, as root, and leaves its own list alone. */
export const listUpdates = (api: Api, t: ToolsTarget, fresh = false) => post(api, t, '/updates', { fresh }, isUpdates);
export interface PackageChoice {
  name: string;
  version: string;
}
export const planUpdates = (api: Api, t: ToolsTarget, packages: PackageChoice[]) => post(api, t, '/updates/plan', { packages }, isPlan);
export const refreshUpdates = (api: Api, t: ToolsTarget, confirm: Confirm) => post<unknown>(api, t, '/updates/refresh', { confirm });
export const installUpdates = (api: Api, t: ToolsTarget, packages: PackageChoice[], hash: string, removals: boolean, confirm: Confirm) =>
  post<unknown>(api, t, '/updates/install', { packages, hash, removals, confirm });
export const restartHost = (api: Api, t: ToolsTarget, confirm: Confirm) => post<unknown>(api, t, '/restart', { confirm });
export const shutDownHost = (api: Api, t: ToolsTarget, confirm: Confirm) => post<unknown>(api, t, '/shut-down', { confirm });

/** Sends the password once. The caller drops it, whatever the answer. */
export const turnOnSudo = (api: Api, t: ToolsTarget, password: string) =>
  post(api, t, '/sudo', { password }, (d): d is { seconds: number } => isObj(d) && int(d.seconds));
export const turnOffSudo = (api: Api, t: ToolsTarget) => post<unknown>(api, t, '/sudo/off', { left: false });
/** The user left the host's page, perhaps by closing the window. */
export const leaveSudo = (api: Api, t: ToolsTarget) => api.last(`${base(t)}/sudo/off`, { left: true });
const sudoHostsPath = (ws: string) => `/api/workspaces/${enc(ws)}/sudo-hosts`;
export const listSudoHosts = (api: Api, ws: string) => api.send('GET', sudoHostsPath(ws), undefined, isSudoHosts);
export const allowSudo = (api: Api, ws: string, hostId: string, allow: boolean) =>
  api.send<unknown>(allow ? 'PUT' : 'DELETE', `${sudoHostsPath(ws)}/${enc(hostId)}`);

export const failureText = <T>(res: ApiResult<T>) => (res.ok ? '' : errorText(res));

/**
 * Whether a change may have happened although it failed: the server says it
 * does not know, its answer never came or is not understood, or something in
 * between gave up on it (a time limit or a proxy, which send no code).
 */
export const unknownOutcome = <T>(res: ApiResult<T>) =>
  !res.ok && (res.status === 0 || res.status < 300 || (res.kind === 'error' && (res.code === 'unknown' || (res.status >= 500 && !res.code))));
