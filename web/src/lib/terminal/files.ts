// Calls and helpers for the files (SFTP) pane. Listings are checked field
// by field; names, targets and paths stay plain strings that the pane only
// ever renders as text (T21). Downloads are plain same-origin links, which
// the browser streams to disk; uploads go through Api.upload.
import type { Api, ApiResult, Upload } from '../api';
import { enc } from '../workspace/api';

export type EntryKind = 'file' | 'dir' | 'link' | 'other';

export interface Entry {
  name: string;
  kind: EntryKind;
  size: number;
  mode: string;
  modified: string;
  /** A link's target, as display text. */
  target: string;
  /** What a link points to, when the host resolved it. */
  targetKind: EntryKind | '';
  /** The host sent a name that cannot be shown or used faithfully. */
  unsafe: boolean;
}

export interface Listing {
  /** The resolved absolute path of the listed directory. */
  path: string;
  home: string;
  entries: Entry[];
  truncated: boolean;
}

const kinds: readonly string[] = ['file', 'dir', 'link', 'other'];

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string';
const optStr = (v: unknown) => v === undefined || isStr(v);

function entryOf(v: unknown): Entry | null {
  if (!isObj(v) || !isStr(v.name) || !isStr(v.kind) || !kinds.includes(v.kind)) return null;
  if (typeof v.size !== 'number' || !isStr(v.mode) || !isStr(v.modified)) return null;
  if (!optStr(v.target) || !optStr(v.target_kind) || (v.unsafe !== undefined && typeof v.unsafe !== 'boolean')) return null;
  const tk = (v.target_kind as string | undefined) ?? '';
  return {
    name: v.name,
    kind: v.kind as EntryKind,
    size: v.size,
    mode: v.mode,
    modified: v.modified,
    target: (v.target as string | undefined) ?? '',
    targetKind: kinds.includes(tk) ? (tk as EntryKind) : '',
    unsafe: v.unsafe === true,
  };
}

function listingOf(v: unknown): Listing | null {
  if (!isObj(v) || !isStr(v.path) || !isStr(v.home) || !Array.isArray(v.entries) || typeof v.truncated !== 'boolean') return null;
  const entries = v.entries.map(entryOf);
  if (entries.some((e) => e === null)) return null;
  return { path: v.path, home: v.home, entries: entries as Entry[], truncated: v.truncated };
}

export interface FilesTarget {
  workspace: string;
  hostId: string;
  endpointId: string;
}

const sftpBase = (t: FilesTarget) =>
  `/api/workspaces/${enc(t.workspace)}/hosts/${enc(t.hostId)}/endpoints/${enc(t.endpointId)}/sftp`;

/** Lists a directory; an empty path lists the remote home directory. login is the ticket of a typed login. */
export async function listFiles(api: Api, t: FilesTarget, path: string, login?: string): Promise<ApiResult<Listing>> {
  const res = await api.send('POST', `${sftpBase(t)}/list`, login ? { path, login } : { path }, (d): d is Listing => listingOf(d) !== null);
  return res.ok ? { ...res, data: listingOf(res.data)! } : res;
}

/** The same-origin URL a download link points at. */
export const downloadHref = (t: FilesTarget, path: string) =>
  `${sftpBase(t)}/file?${new URLSearchParams({ path })}`;

/** Uploads file as dir/name; overwrite replaces an existing regular file. */
export function uploadFile(
  api: Api,
  t: FilesTarget,
  dir: string,
  name: string,
  overwrite: boolean,
  file: Blob,
  onProgress: (sent: number, total: number) => void,
): Upload<unknown> {
  // The server refuses a body of another length before it touches the file.
  const q = new URLSearchParams({ dir, name, overwrite: String(overwrite), size: String(file.size) });
  return api.upload(`${sftpBase(t)}/file?${q}`, file, onProgress);
}

/** An absolute path's directories from the root: ['/', '/etc', '/etc/ssh']. */
export function crumbs(path: string): { name: string; path: string }[] {
  const out = [{ name: '/', path: '/' }];
  let cur = '';
  for (const part of path.split('/').filter(Boolean)) {
    cur += `/${part}`;
    out.push({ name: part, path: cur });
  }
  return out;
}

export const parentOf = (path: string) => (path === '/' ? '/' : path.replace(/\/[^/]*$/, '') || '/');

export const joinPath = (dir: string, name: string) => (dir === '/' ? `/${name}` : `${dir}/${name}`);

/** Largest upload the server takes (T3.3a decision 8). */
export const maxUpload = 2 * 1024 ** 3;

/** A size for people: "512 B", "1.5 KiB", "3.0 GiB". */
export function formatSize(n: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${v} B` : `${v.toFixed(1)} ${units[i]}`;
}

/** A modification time as local date and minute, or the raw text if it is not a date. */
export function formatTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

// The two-sided file view (R0.11): changes and the editor on a host,
// transfer jobs, and on the desktop the opened folders of this computer.

export type Conflict = 'overwrite' | 'skip' | 'keep_both';

/** Most names one transfer takes, as on the server. */
export const maxNames = 1000;
/** The editor's limit, as on the server. */
export const maxText = 1 << 20;

/** A folder of this computer the user opened. Its path is only shown. */
export interface LocalFolder {
  id: string;
  name: string;
  path: string;
}

/** One row of either side. Mode and target are a host's only; hidden is a local flag or a dot name. */
export interface Row {
  name: string;
  kind: EntryKind;
  size: number;
  modified: string;
  hidden: boolean;
  unsafe: boolean;
  mode: string;
  target: string;
  targetKind: EntryKind | '';
}

export const rowOfEntry = (e: Entry): Row => ({ ...e, hidden: e.name.startsWith('.') });

export const sftpMkdir = (api: Api, t: FilesTarget, path: string, name: string) =>
  api.send('POST', `${sftpBase(t)}/mkdir`, { path, name });
export const sftpRename = (api: Api, t: FilesTarget, path: string, name: string, to: string) =>
  api.send('POST', `${sftpBase(t)}/rename`, { path, name, to });
export const sftpDelete = (api: Api, t: FilesTarget, path: string, name: string, recursive: boolean) =>
  api.send('POST', `${sftpBase(t)}/delete`, { path, name, recursive });
export const sftpChmod = (api: Api, t: FilesTarget, path: string, name: string, mode: number) =>
  api.send('POST', `${sftpBase(t)}/chmod`, { path, name, mode });

export const readText = (api: Api, t: FilesTarget, path: string, name: string) =>
  api.send('POST', `${sftpBase(t)}/text`, { path, name }, (d): d is { content: string; hash: string } => isObj(d) && isStr(d.content) && isStr(d.hash));
export const writeText = (api: Api, t: FilesTarget, path: string, name: string, content: string, hash: string) =>
  api.send('PUT', `${sftpBase(t)}/text`, { path, name, content, hash }, (d): d is { hash: string } => isObj(d) && isStr(d.hash));

export type JobState = 'queued' | 'running' | 'done' | 'failed' | 'cancelled';

export interface Job {
  id: string;
  state: JobState;
  info: { names: string[]; receive: boolean; host: string; dir: string; peerHost: string; peerDir: string };
  files: number;
  filesDone: number;
  bytes: number;
  bytesDone: number;
  skipped: number;
  failed: number;
  failures: { name: string; code: string; left?: string }[];
  /** The copy a half-done change left on the host. */
  left?: string;
  current: string;
  code: string;
}

const jobStates: readonly string[] = ['queued', 'running', 'done', 'failed', 'cancelled'];
const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v) && v >= 0;

function jobOf(v: unknown): Job | null {
  if (!isObj(v) || !isStr(v.id) || !/^[A-Za-z0-9_-]{1,64}$/.test(v.id) || !isStr(v.state) || !jobStates.includes(v.state)) return null;
  const i = v.info;
  if (!isObj(i) || !Array.isArray(i.names) || !i.names.every(isStr) || typeof i.receive !== 'boolean') return null;
  if (!isStr(i.host) || !isStr(i.dir) || !optStr(i.peer_host) || !isStr(i.peer_dir)) return null;
  const n = [v.files, v.files_done, v.bytes, v.bytes_done, v.skipped, v.failed];
  if (!n.every(isNum) || !Array.isArray(v.failures) || !optStr(v.current) || !optStr(v.code) || !optStr(v.left)) return null;
  if (!v.failures.every((f) => isObj(f) && isStr(f.name) && isStr(f.code) && optStr(f.left))) return null;
  const [files, filesDone, bytes, bytesDone, skipped, failed] = n as number[];
  return {
    id: v.id,
    state: v.state as JobState,
    info: { names: i.names as string[], receive: i.receive, host: i.host, dir: i.dir, peerHost: (i.peer_host as string | undefined) ?? '', peerDir: i.peer_dir },
    files,
    filesDone,
    bytes,
    bytesDone,
    skipped,
    failed,
    failures: v.failures as Job['failures'],
    current: (v.current as string | undefined) ?? '',
    code: (v.code as string | undefined) ?? '',
    left: v.left as string | undefined,
  };
}

export type Peer = { host: string; endpoint: string; dir: string } | { folder: string; dir: string };

export interface TransferRequest {
  dir: string;
  names: string[];
  peer: Peer;
  receive: boolean;
  conflict: Conflict;
}

const transfersPath = (workspace: string) => `/api/workspaces/${enc(workspace)}/transfers`;

export const startTransfer = (api: Api, t: FilesTarget, body: TransferRequest) =>
  api.send('POST', `${sftpBase(t)}/transfers`, body, (d): d is unknown => jobOf(d) !== null);

export async function listTransfers(api: Api, workspace: string): Promise<ApiResult<Job[]>> {
  const res = await api.send('GET', transfersPath(workspace), undefined, (d): d is { transfers: unknown[] } =>
    isObj(d) && Array.isArray(d.transfers) && d.transfers.every((j) => jobOf(j) !== null),
  );
  return res.ok ? { ...res, data: res.data.transfers.map((j) => jobOf(j)!) } : res;
}

export const clearTransfers = (api: Api, workspace: string) => api.send('DELETE', transfersPath(workspace));
export const cancelTransfer = (api: Api, workspace: string, id: string) => api.send('DELETE', `${transfersPath(workspace)}/${enc(id)}`);

const localBase = '/api/desktop/files';

function folderOf(v: unknown): LocalFolder | null {
  return isObj(v) && isStr(v.id) && isStr(v.name) && isStr(v.path) ? { id: v.id, name: v.name, path: v.path } : null;
}

export async function openFolders(api: Api): Promise<ApiResult<LocalFolder[]>> {
  const res = await api.send('GET', `${localBase}/folders`, undefined, (d): d is { folders: unknown[] | null } =>
    isObj(d) && (d.folders === null || (Array.isArray(d.folders) && d.folders.every((f) => folderOf(f) !== null))),
  );
  return res.ok ? { ...res, data: (res.data.folders ?? []).map((f) => folderOf(f)!) } : res;
}

/** Opens the system's folder dialog; data is null when nothing was chosen. Only on a user's click. */
export async function chooseFolder(api: Api): Promise<ApiResult<LocalFolder | null>> {
  const res = await api.chooseFolder();
  if (!res.ok) return res;
  if (res.status === 204) return { ...res, data: null };
  const folder = folderOf(res.data);
  return folder ? { ...res, data: folder } : { ok: false, kind: 'error', status: res.status, message: 'The app sent an answer the page does not understand.' };
}

export const forgetFolder = (api: Api, id: string) => api.send('DELETE', `${localBase}/folders/${enc(id)}`);

function localRow(v: unknown): Row | null {
  if (!isObj(v) || !isStr(v.name) || !isStr(v.kind) || !kinds.includes(v.kind) || typeof v.size !== 'number' || !isStr(v.modified)) return null;
  return { name: v.name, kind: v.kind as EntryKind, size: v.size, modified: v.modified, hidden: v.hidden === true, unsafe: v.unsafe === true, mode: '', target: '', targetKind: '' };
}

export async function listLocal(api: Api, folder: string, dir: string): Promise<ApiResult<{ rows: Row[]; truncated: boolean }>> {
  const res = await api.send('POST', `${localBase}/list`, { folder, dir }, (d): d is { entries: unknown[] | null; truncated: boolean } =>
    isObj(d) && typeof d.truncated === 'boolean' && (d.entries === null || (Array.isArray(d.entries) && d.entries.every((e) => localRow(e) !== null))),
  );
  return res.ok ? { ...res, data: { rows: (res.data.entries ?? []).map((e) => localRow(e)!), truncated: res.data.truncated } } : res;
}

export const localMkdir = (api: Api, folder: string, dir: string, name: string) => api.send('POST', `${localBase}/mkdir`, { folder, dir, name });
export const localRename = (api: Api, folder: string, dir: string, name: string, to: string) => api.send('POST', `${localBase}/rename`, { folder, dir, name, to });
export const localDelete = (api: Api, folder: string, dir: string, name: string, recursive: boolean) =>
  api.send('POST', `${localBase}/delete`, { folder, dir, name, recursive });

/** The app's words for the codes of a transfer job, which carry no message of their own. */
const codeText: Record<string, string> = {
  exists: 'A file or folder with that name is there already.',
  no_such_file: 'The file or folder is no longer there.',
  no_folder: 'The folder of this computer is no longer open.',
  permission_denied: 'Access was denied.',
  too_many: 'Too much for one copy: at most 10,000 files and folders, 32 deep, 64 GiB.',
  too_large: 'The file is larger than 2 GiB.',
  timeout: 'No data moved for a while, so it was stopped.',
  changed: 'The file changed while it was copied.',
  owner: 'The file belongs to another user, and replacing it would change its owner.',
  left_behind: 'The change did not finish. A copy was left on the host next to the file; nothing was deleted.',
  protected: "Lumarack's own folder cannot be read or changed here.",
  bad_name: 'The name is not allowed at the destination.',
  bad_path: 'The path is not valid.',
  not_regular: 'Only regular files can be copied.',
  not_directory: 'That is not a folder.',
  short: 'The file ended before all of it arrived.',
  remote_failure: 'The host could not complete the operation.',
  sftp_refused: 'The host refused SFTP.',
  limit: 'Too many connections or transfers. Wait for some to finish.',
  rate: 'Too many connections opened. Wait and try again.',
  closed: 'The connection was closed.',
  session_ended: 'You were signed out.',
  sealed: 'The vault is sealed.',
  forbidden: 'You may not use that host.',
  not_found: 'The host or endpoint no longer exists.',
  unreachable: 'The host cannot be reached.',
  handshake: 'The SSH handshake failed.',
  auth_method: 'The host does not accept this kind of login: it wants a key instead of a password, or the other way round.',
  algorithms: 'The host knows only outdated SSH encryption.',
  jump_auth_failed: 'A jump host rejected its login.',
  jump_no_credential: 'A jump host has no login.',
  auth_failed: 'The host rejected the login.',
  new_address: 'An admin must confirm first that the saved password may go to this address.',
  no_credential: 'No credential profile is assigned.',
  host_key_unconfirmed: 'The host key is not confirmed.',
  host_key_changed: 'The host key changed.',
  host_key_type: 'The host key type is not accepted.',
  denied_address: 'That address may not be used.',
  jump_chain: 'The jump host chain cannot be used.',
};

/** codeWords, and the name of a copy that was left. */
export const failureWords = (code: string, left?: string) => codeWords(code) + (left ? ` Its name: ${left}` : '');

export const codeWords = (code: string) => (Object.hasOwn(codeText, code) ? codeText[code] : 'It could not be done.');

/** "name (2).ext", the server's rule for keeping both (transfer.freeName). */
export function freeName(taken: ReadonlySet<string>, name: string): string | null {
  const dot = name.lastIndexOf('.');
  const ext = dot > 0 ? name.slice(dot) : '';
  const stem = name.slice(0, name.length - ext.length);
  for (let n = 2; n < 102; n++) {
    const c = `${stem} (${n})${ext}`;
    if (!taken.has(c)) return c;
  }
  return null;
}
