// Typed calls for inventory import and export (T6.1e). An import file is
// hostile input (T21, T35, T36, T38): the preview the server sends back is
// checked field by field, every string it carries is cleaned and cut again
// here, and codes map to the app's own words from a fixed table. Nothing
// from a file is ever rendered as markup, a link, a class or a style.
import type { Api, ApiError, ApiResult } from '../api';
import { clean } from '../redfish/api';
import { enc } from '../workspace/api';

export const exportFormats = ['json', 'csv'] as const;
export type ExportFormat = (typeof exportFormats)[number];

export const importFormats = ['csv', 'json', 'ssh_config', 'putty', 'mobaxterm'] as const;
export type ImportFormat = (typeof importFormats)[number];

export type OnConflict = 'skip' | 'copy' | 'fail';

/** The server's body bound (T6.1 Decision 4): a larger file is refused before it is sent. */
export const maxImportBytes = 4 << 20;
/** Issues of each kind the server sends at most, and so the most kept here. */
export const maxIssues = 200;
/** Characters of a field name and a file reference kept, as on the server. */
const maxField = 32;
export const maxRef = 256;

const base = (ws: string) => `/api/workspaces/${enc(ws)}`;

/** The same-origin URL an export link points at; the browser sends the session cookie and Sec-Fetch-Site. */
export function exportHref(ws: string, format: ExportFormat): string {
  return `${base(ws)}/export?${new URLSearchParams({ format })}`;
}

/**
 * The file name a Save As dialog suggests (T8.D4), like the server's
 * attachment name: the workspace, "inventory" and the UTC time, with every
 * character but ASCII letters, digits, ".", "-" and "_" replaced.
 */
export function exportFileName(workspace: string, format: ExportFormat, now = new Date()): string {
  const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
  const name = workspace.replace(/[^A-Za-z0-9._-]/gu, '_').replace(/^\.+|\.+$/g, '').slice(0, 64) || 'workspace';
  return `${name}-inventory-${stamp}.${format}`;
}

/** What the native Save panel's call answers: the file's base name, or nothing saved when cancelled. */
export interface ExportDialogResult {
  saved: boolean;
  name: string;
}

function isDialogResult(v: unknown): v is { saved: boolean; name?: string } {
  return isObj(v) && typeof v.saved === 'boolean' && (v.name === undefined || typeof v.name === 'string');
}

/**
 * Exports through the native Save panel Go opens (macOS and Linux, T10.4):
 * the WebView there has no showSaveFilePicker. The page sends the format
 * only and learns the chosen file's base name, never a path.
 */
export async function exportWithDialog(api: Api, ws: string, format: ExportFormat): Promise<ApiResult<ExportDialogResult>> {
  const res = await api.send('POST', `${base(ws)}/export/dialog`, { format }, isDialogResult);
  if (!res.ok) return res;
  // The name is shown, so it is cleaned and cut like every other file-derived string.
  return { ok: true, status: res.status, data: { saved: res.data.saved, name: clean(res.data.name ?? '', 128) } };
}

/** The part of the File System Access API that Save As uses (WebView2 has it, T8.D4). */
export interface SaveFilePicker {
  (options: {
    suggestedName: string;
    types: { description: string; accept: Record<string, string[]> }[];
  }): Promise<{ name: string; createWritable: () => Promise<WritableStream<Uint8Array>> }>;
}

/** The browser's Save As picker, when it has one. */
export function saveFilePicker(): SaveFilePicker | null {
  const picker = (window as unknown as { showSaveFilePicker?: unknown }).showSaveFilePicker;
  return typeof picker === 'function' ? (picker.bind(window) as SaveFilePicker) : null;
}

/** The import format a file name suggests; ssh_config files usually have no extension. */
export function guessFormat(name: string): ImportFormat {
  const n = name.toLowerCase();
  if (n.endsWith('.reg')) return 'putty';
  if (n.endsWith('.mxtsessions') || n.endsWith('.ini')) return 'mobaxterm';
  if (n.endsWith('.csv')) return 'csv';
  if (n.endsWith('.json')) return 'json';
  return 'ssh_config';
}

export interface ImportOptions {
  format: ImportFormat;
  /** The target folder's ID; null is the workspace's top level. */
  folder: string | null;
  onConflict: OnConflict;
}

export interface Issue {
  line: number;
  field: string;
  code: string;
  /** A cleaned IdentityFile path, shown as a reference only; '' otherwise. */
  ref: string;
}

export interface Preview {
  foldersCreated: number;
  hostsCreated: number;
  hostsSkipped: number;
  /** Hosts created under a new name because theirs was taken. */
  hostsCopied: number;
  endpoints: number;
  errorCount: number;
  warningCount: number;
  errors: Issue[];
  warnings: Issue[];
  planHash: string;
}

/** The app's own words for each issue code; an unknown code gets a generic one. */
const issueText: Record<string, string> = {
  invalid_name: 'The name is not valid.',
  invalid_folder: 'The folder path is not valid, or too deep.',
  invalid_address: 'The address is not a valid IP address or DNS name.',
  invalid_port: 'The port must be 1 to 65535.',
  invalid_kind: 'The endpoint kind must be ssh, bmc, https, vnc or rdp.',
  invalid_driver: 'The BMC driver is not one Lumarack knows.',
  invalid_notes: 'The notes are too long or hold characters that are not allowed.',
  invalid_tags: 'A tag is not valid, or there are too many.',
  invalid_environment: 'The environment must be prod, staging or lab.',
  invalid_ssh_user: 'The SSH user is not valid.',
  invalid_jump_host: 'The jump host is not a host of this file or workspace.',
  invalid_font_size: 'The terminal font size must be a whole number from 8 to 32.',
  incomplete_endpoint: 'The endpoint is missing its kind or address.',
  too_many_endpoints: 'The host has more endpoints than allowed.',
  duplicate_host: 'The host name appears more than once in the file.',
  duplicate_folder: 'The folder appears more than once in the file.',
  host_conflict: 'A host with this name already exists in the workspace.',
  column_count: 'The row has the wrong number of columns.',
  cell_too_long: 'A cell is longer than 4 KiB.',
  invalid_line: 'The line cannot be read.',
  too_many_hosts: 'The import would create more hosts than allowed.',
  too_many_folders: 'The import would create more folders than allowed.',
  include_ignored: 'Include is not followed; no other file is read.',
  match_skipped: 'The Match block is skipped and never evaluated.',
  command_ignored: 'The command is ignored; nothing is ever run.',
  keyword_ignored: 'The keyword is ignored.',
  identity_file: 'Needs an SSH credential profile. The key file is not read.',
  proxy_command_ignored: 'ProxyCommand is ignored: add a jump host if it needs one.',
  address_in_use: 'Another host in the workspace already uses this address.',
  folder_settings_ignored: 'The folder exists already; its own settings are kept.',
  host_copied: 'A host with this name already exists; this one is imported as',
  session_skipped: 'The session is skipped: it is not SSH, or has no usable address.',
  password_omitted: 'The file holds passwords. None was imported.',
  user_dropped: 'The user name is not one Lumarack accepts, and is left out.',
};

const hostConflictSkipped = 'A host with this name already exists; it is skipped.';

/** The message for an issue; warnings and errors may share a code. */
export function issueMessage(issue: Issue, warning: boolean): string {
  if (warning && issue.code === 'host_conflict') return hostConflictSkipped;
  // The server reuses two codes for a VNC or RDP endpoint's own fields.
  if (issue.field === 'via') return 'The connection path (via) or a VNC or RDP field does not fit this endpoint: via is empty, network or ssh.';
  if (issue.field === 'username' && issue.code === 'invalid_ssh_user') return 'The user name or domain of the VNC or RDP endpoint is not valid; only RDP has them.';
  return Object.hasOwn(issueText, issue.code) ? issueText[issue.code] : 'The entry has a problem the app cannot describe.';
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const count = (v: unknown): number | null => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? v : null);

function issueOf(v: unknown): Issue | null {
  if (!isObj(v)) return null;
  const line = count(v.line);
  if (line === null || typeof v.code !== 'string') return null;
  const code = /^[a-z_]{1,40}$/.test(v.code) ? v.code : 'unknown';
  return {
    line,
    field: typeof v.field === 'string' ? clean(v.field, maxField) : '',
    code,
    ref: typeof v.ref === 'string' ? clean(v.ref, maxRef) : '',
  };
}

function issuesOf(v: unknown): Issue[] | null {
  if (!Array.isArray(v)) return null;
  const out: Issue[] = [];
  for (const item of v.slice(0, maxIssues)) {
    const i = issueOf(item);
    if (i) out.push(i);
  }
  return out;
}

/** A preview (or an import's answer) as the UI uses it; null when the body is not one. */
export function parsePreview(data: unknown): Preview | null {
  if (!isObj(data)) return null;
  const n = ['folders_created', 'hosts_created', 'hosts_skipped', 'endpoints', 'error_count', 'warning_count'].map((k) => count(data[k]));
  const errors = issuesOf(data.errors);
  const warnings = issuesOf(data.warnings);
  if (n.some((x) => x === null) || !errors || !warnings) return null;
  const hash = typeof data.plan_hash === 'string' && /^[0-9a-f]{64}$/.test(data.plan_hash) ? data.plan_hash : '';
  const [foldersCreated, hostsCreated, hostsSkipped, endpoints, errorCount, warningCount] = n as number[];
  const hostsCopied = count(data.hosts_copied) ?? 0;
  return { foldersCreated, hostsCreated, hostsSkipped, hostsCopied, endpoints, errorCount, warningCount, errors, warnings, planHash: hash };
}

const isPreview = (data: unknown): data is unknown => parsePreview(data) !== null;

/** The query of an import call: the options only, never file content. */
function importPath(ws: string, o: ImportOptions, plan?: string): string {
  const q = new URLSearchParams({ format: o.format, on_conflict: o.onConflict });
  if (o.folder) q.set('folder', o.folder);
  if (plan !== undefined) q.set('plan', plan);
  return `${base(ws)}/${plan === undefined ? 'import/preview' : 'import'}?${q}`;
}

export type ImportResult =
  | { ok: true; preview: Preview }
  /** preview is set when the server explains the refusal with the file's errors (422). */
  | { ok: false; error: ApiError; preview: Preview | null; line: number | null };

async function call(api: Api, path: string, file: Blob): Promise<ImportResult> {
  const res = await api.postFile(path, file, isPreview);
  if (res.ok) return { ok: true, preview: parsePreview(res.data)! };
  const body = 'body' in res ? res.body : undefined;
  const line = isObj(body) ? count(body.line) : null;
  return { ok: false, error: res, preview: res.status === 422 ? parsePreview(body) : null, line };
}

/** Parses and plans the file without writing anything. */
export function previewImport(api: Api, ws: string, file: Blob, o: ImportOptions): Promise<ImportResult> {
  return call(api, importPath(ws, o), file);
}

/** Applies exactly the previewed plan: the same file and options, and its plan_hash. */
export function applyImport(api: Api, ws: string, file: Blob, o: ImportOptions, planHash: string): Promise<ImportResult> {
  return call(api, importPath(ws, o, planHash), file);
}
