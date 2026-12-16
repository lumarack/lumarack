// Typed calls for runbooks (T10.2a storage routes, T10.2b preview and start).
// Every answer is checked for the fields the page reads and bounded. YAML,
// step text, file names and host names are hostile text (T21): shown as
// text nodes only, with control characters written as escapes.
import type { Api, ApiError, ApiResult } from '../api';
import { isCount, isId, isObj, isStr, isTime, nameOf, targetsOf, type Preview, type Target, type Targets } from '../runs/api';
import { enc } from '../workspace/api';

/** The YAML text at most, in bytes (internal/core/runbook MaxBodyBytes). */
export const maxBodyBytes = 64 * 1024;
export const maxFileBytes = 1 << 20;
export const maxFiles = 16;
export const fileNamePattern = /^[A-Za-z0-9._-]{1,64}$/;

export interface Summary {
  id: string;
  name: string;
  description: string;
  revision: number;
  steps: number;
  params: number;
  files: number;
  missing: number;
  manifestSha256: string;
  updatedByName: string;
  updatedAt: string;
}

export interface FileInfo {
  name: string;
  size: number;
  sha256: string;
}

export interface Step {
  name: string;
  run: string;
  copy: { file: string; dest: string; mode: string } | null;
  sudo: boolean;
  timeoutSeconds: number;
}

export interface Runbook {
  id: string;
  name: string;
  revision: number;
  /** '' for a folder-scoped member, who reads no raw text. */
  body: string;
  manifestSha256: string;
  spec: {
    description: string;
    params: { name: string; pattern: string }[];
    /** null for a scoped member, or when the runbook has none. */
    targets: { tags: string[]; environment: string[]; folder: string } | null;
    strategy: { batchSize: number; maxFailPercent: number; timeoutSeconds: number };
    steps: Step[];
  };
  files: FileInfo[];
  missing: string[];
  updatedByName: string;
  updatedAt: string;
}

export interface Revision {
  revision: number;
  name: string;
  body: string;
  manifestSha256: string;
  files: FileInfo[];
  updatedByName: string;
  updatedAt: string;
}

export interface StepView {
  index: number;
  name: string;
  kind: 'run' | 'copy';
  sudo: boolean;
  timeoutSeconds: number;
  command: string;
  file: string;
  fileSha256: string;
  fileSize: number;
  dest: string;
  mode: string;
  destructive: boolean;
}

export interface RunbookPreview {
  previewId: string;
  expiresAt: string;
  revision: number;
  manifestSha256: string;
  hosts: Target[];
  skipped: Target[];
  /** Host IDs of each batch, in order. */
  batches: string[][];
  steps: StepView[];
  strategy: { batchSize: number; maxFailPercent: number; timeoutSeconds: number };
  concurrency: number;
  prod: boolean;
  destructive: boolean;
}

const isNum = (v: unknown): v is number => isCount(v);
const text = (v: unknown, max: number): string => (isStr(v) ? [...v].slice(0, max).join('') : '');
const list = <T>(v: unknown, of: (x: unknown) => T | null, max: number): T[] | null => {
  if (!Array.isArray(v) || v.length > max) return null;
  const out = v.map(of);
  return out.every((x) => x !== null) ? (out as T[]) : null;
};

function fileOf(v: unknown): FileInfo | null {
  if (!isObj(v) || !isStr(v.name) || !fileNamePattern.test(v.name) || !isNum(v.size) || !isStr(v.sha256)) return null;
  return { name: v.name, size: v.size, sha256: text(v.sha256, 64) };
}

function summaryOf(v: unknown): Summary | null {
  if (!isObj(v) || !isId(v.id) || !isStr(v.name) || !isNum(v.revision) || !isNum(v.steps) || !isNum(v.params)) return null;
  if (!isNum(v.files) || !isNum(v.missing) || !isTime(v.updatedAt)) return null;
  return {
    id: v.id,
    name: nameOf(v.name),
    description: text(v.description, 512),
    revision: v.revision,
    steps: v.steps,
    params: v.params,
    files: v.files,
    missing: v.missing,
    manifestSha256: text(v.manifestSha256, 64),
    updatedByName: nameOf(v.updatedByName),
    updatedAt: v.updatedAt,
  };
}

const strategyOf = (v: unknown) =>
  isObj(v) && isNum(v.batchSize) && isNum(v.maxFailPercent) && isNum(v.timeoutSeconds)
    ? { batchSize: v.batchSize, maxFailPercent: v.maxFailPercent, timeoutSeconds: v.timeoutSeconds }
    : null;

const strings = (v: unknown, max: number) => (Array.isArray(v) ? v.filter(isStr).slice(0, max).map((s) => text(s, 128)) : []);

function stepOf(v: unknown): Step | null {
  if (!isObj(v) || !isStr(v.name) || !isNum(v.timeoutSeconds)) return null;
  const c = v.copy;
  return {
    name: text(v.name, 256),
    run: text(v.run, 8192),
    copy: isObj(c) ? { file: text(c.file, 64), dest: text(c.dest, 4096), mode: text(c.mode, 8) } : null,
    sudo: v.sudo === true,
    timeoutSeconds: v.timeoutSeconds,
  };
}

export function runbookOf(v: unknown): Runbook | null {
  if (!isObj(v) || !isId(v.id) || !isStr(v.name) || !isNum(v.revision) || !isStr(v.body) || v.body.length > maxBodyBytes) return null;
  const s = isObj(v.spec) ? v.spec : null;
  const strategy = s && strategyOf(s.strategy);
  const steps = s && list(s.steps, stepOf, 50);
  const files = list(v.files, fileOf, maxFiles);
  if (!s || !strategy || !steps || !files || !isTime(v.updatedAt)) return null;
  const t = isObj(s.targets) ? s.targets : null;
  return {
    id: v.id,
    name: nameOf(v.name),
    revision: v.revision,
    body: v.body,
    manifestSha256: text(v.manifestSha256, 64),
    spec: {
      description: text(s.description, 512),
      params: (Array.isArray(s.params) ? s.params.filter(isObj) : []).slice(0, 8).map((p) => ({ name: text(p.name, 32), pattern: text(p.pattern, 128) })),
      targets: t ? { tags: strings(t.tags, 64), environment: strings(t.environment, 3), folder: text(t.folder, 512) } : null,
      strategy,
      steps,
    },
    files,
    missing: strings(v.missing, 64),
    updatedByName: nameOf(v.updatedByName),
    updatedAt: v.updatedAt,
  };
}

function revisionOf(v: unknown): Revision | null {
  if (!isObj(v) || !isNum(v.revision) || !isStr(v.body) || v.body.length > maxBodyBytes || !isTime(v.updatedAt)) return null;
  const files = list(v.files, fileOf, maxFiles);
  if (!files) return null;
  return {
    revision: v.revision,
    name: nameOf(v.name),
    body: v.body,
    manifestSha256: text(v.manifestSha256, 64),
    files,
    updatedByName: nameOf(v.updatedByName),
    updatedAt: v.updatedAt,
  };
}

function stepViewOf(v: unknown): StepView | null {
  if (!isObj(v) || !isNum(v.index) || !isStr(v.name) || (v.kind !== 'run' && v.kind !== 'copy') || !isNum(v.timeoutSeconds)) return null;
  return {
    index: v.index,
    name: text(v.name, 256),
    kind: v.kind,
    sudo: v.sudo === true,
    timeoutSeconds: v.timeoutSeconds,
    // The final text the host receives, wrapper included; escaped on display.
    command: text(v.command, 32768),
    file: text(v.file, 64),
    fileSha256: text(v.fileSha256, 64),
    fileSize: isNum(v.fileSize) ? v.fileSize : 0,
    dest: text(v.dest, 4096),
    mode: text(v.mode, 8),
    destructive: v.destructive === true,
  };
}

export function runbookPreviewOf(v: unknown): RunbookPreview | null {
  if (!isObj(v) || !isStr(v.previewId) || !/^[A-Za-z0-9_-]{16,128}$/.test(v.previewId) || !isTime(v.expiresAt)) return null;
  const rb = isObj(v.runbook) ? v.runbook : null;
  const hosts = targetsOf(v.hosts);
  const skipped = targetsOf(v.skipped);
  const steps = list(v.steps, stepViewOf, 50);
  const batches = list(v.batches, (b) => (Array.isArray(b) && b.every(isId) ? (b as string[]) : null), 500);
  const strategy = strategyOf(v.strategy);
  if (!rb || !isNum(rb.revision) || !hosts || !skipped || !steps || !batches || !strategy || !isNum(v.concurrency)) return null;
  return {
    previewId: v.previewId,
    expiresAt: v.expiresAt,
    revision: rb.revision,
    manifestSha256: text(rb.manifestSha256, 64),
    hosts,
    skipped,
    batches,
    steps,
    strategy,
    concurrency: v.concurrency,
    prod: v.prod === true,
    destructive: v.destructive === true,
  };
}

/** The preview as the shared confirmation dialog reads it. */
export const asRunPreview = (p: RunbookPreview): Preview => ({
  previewId: p.previewId,
  expiresAt: p.expiresAt,
  hosts: p.hosts,
  skipped: p.skipped,
  prod: p.prod,
  destructive: p.destructive,
  concurrency: p.concurrency,
  timeoutSeconds: p.strategy.timeoutSeconds,
  rerunOf: '',
});

const base = (ws: string) => `/api/workspaces/${enc(ws)}/runbooks`;

async function call<T>(api: Api, method: 'GET' | 'POST' | 'PUT' | 'DELETE', path: string, body: unknown, of: (v: unknown) => T | null): Promise<ApiResult<T>> {
  const res = await api.send(method, path, body, (d): d is unknown => of(d) !== null);
  return res.ok ? { ...res, data: of(res.data)! } : res;
}

export const listRunbooks = (api: Api, ws: string) =>
  call(api, 'GET', base(ws), undefined, (v) => (isObj(v) ? list(v.runbooks, summaryOf, 200) : null));

export const getRunbook = (api: Api, ws: string, id: string) => call(api, 'GET', `${base(ws)}/${enc(id)}`, undefined, runbookOf);

export const listRevisions = (api: Api, ws: string, id: string) =>
  call(api, 'GET', `${base(ws)}/${enc(id)}/revisions`, undefined, (v) => (isObj(v) ? list(v.revisions, revisionOf, 100) : null));

export const createRunbook = (api: Api, ws: string, body: string) => call(api, 'POST', base(ws), { body }, runbookOf);

export const updateRunbook = (api: Api, ws: string, id: string, revision: number, body: string) =>
  call(api, 'PUT', `${base(ws)}/${enc(id)}`, { revision, body }, runbookOf);

export const deleteRunbook = (api: Api, ws: string, id: string) => api.send<undefined>('DELETE', `${base(ws)}/${enc(id)}`);

export const deleteFile = (api: Api, ws: string, id: string, revision: number, name: string) =>
  call(api, 'DELETE', `${base(ws)}/${enc(id)}/files/${enc(name)}?revision=${revision}`, undefined, runbookOf);

export async function putFile(api: Api, ws: string, id: string, revision: number, file: File): Promise<ApiResult<Runbook>> {
  if (!fileNamePattern.test(file.name) || file.size > maxFileBytes) {
    return { ok: false, kind: 'error', status: 0, message: 'A file name has 1 to 64 letters, digits, dots, dashes or underscores, and a file is at most 1 MiB.' };
  }
  const res = await api.postFile(
    `${base(ws)}/${enc(id)}/files/${enc(file.name)}?revision=${revision}`,
    file,
    (d): d is unknown => runbookOf(d) !== null,
    'PUT',
  );
  return res.ok ? { ...res, data: runbookOf(res.data)! } : res;
}

export interface PreviewInput {
  revision: number;
  params: Record<string, string>;
  /** null runs the runbook's own targets. */
  targets: Targets | null;
  concurrency: number;
}

export function previewRunbook(api: Api, ws: string, id: string, p: PreviewInput) {
  const body: Record<string, unknown> = { revision: p.revision, params: p.params, concurrency: p.concurrency };
  if (p.targets) body.targets = p.targets;
  return call(api, 'POST', `${base(ws)}/${enc(id)}/preview`, body, runbookPreviewOf);
}

/** Starts the previewed run; the server runs the steps it stored, never ones sent again. */
export function startRunbook(api: Api, ws: string, previewId: string, confirmEnvironment: string, confirmDestructive: boolean) {
  return call(api, 'POST', `/api/workspaces/${enc(ws)}/runbook-runs`, { previewId, confirmEnvironment, confirmDestructive }, (d) =>
    isObj(d) && isId(d.id) ? d.id : null,
  );
}

/** A server refusal as one line; a refused text names its line and column, never the text. */
export function saveError(res: ApiError): string {
  switch (res.code) {
    case 'runbook_changed':
      return 'Someone changed this runbook. Reload it, then make your change again.';
    case 'files_missing':
      return 'The runbook copies files that are not attached. Attach them first.';
    case 'invalid':
    case 'secret':
      return res.kind === 'error' && res.line ? `Line ${res.line}${res.column ? `, column ${res.column}` : ''}: ${res.message}` : res.message;
    default:
      return res.message;
  }
}
