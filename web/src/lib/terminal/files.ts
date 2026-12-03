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

/** Lists a directory; an empty path lists the remote home directory. */
export async function listFiles(api: Api, t: FilesTarget, path: string): Promise<ApiResult<Listing>> {
  const res = await api.send('POST', `${sftpBase(t)}/list`, { path }, (d): d is Listing => listingOf(d) !== null);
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
  const q = new URLSearchParams({ dir, name, overwrite: String(overwrite) });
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
