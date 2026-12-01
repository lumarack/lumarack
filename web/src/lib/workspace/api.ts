// Typed calls for the workspace screens. Every answer is checked for the
// fields the UI reads; IDs in paths are always encoded.
import type { Api, ApiResult } from '../api';
import type { Environment } from '../types';

export type Role = 'admin' | 'operator' | 'viewer';

export interface Workspace {
  id: string;
  name: string;
  role: Role;
}

export interface Folder {
  id: string;
  parentId: string | null;
  name: string;
  sortOrder: number;
}

export interface Host {
  id: string;
  folderId: string | null;
  name: string;
  /** The resolved environment; null when no level sets one. */
  environment: Environment | null;
}

export interface HostPage {
  hosts: Host[];
  next: string | null;
}

export interface SmartFolder {
  id: string;
  name: string;
  corrupt: boolean;
}

/** Which hosts a page lists: a folder's own, or those outside any folder. */
export type HostGroup = { folder: string } | { unfiled: true };

/** Hosts per page in the tree. */
export const hostPageSize = 500;

const roles: readonly string[] = ['admin', 'operator', 'viewer'];
const environments: readonly string[] = ['prod', 'staging', 'lab'];

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

function isStr(v: unknown): v is string {
  return typeof v === 'string';
}

function isNullableStr(v: unknown): v is string | null {
  return v === null || typeof v === 'string';
}

function listOf<T>(key: string, item: (v: unknown) => T | null) {
  return (data: unknown): data is Record<string, T[]> => {
    if (!isObj(data) || !Array.isArray(data[key])) return false;
    return (data[key] as unknown[]).every((v) => item(v) !== null);
  };
}

function workspaceOf(v: unknown): Workspace | null {
  if (!isObj(v) || !isStr(v.id) || !isStr(v.name) || !isStr(v.role) || !roles.includes(v.role)) return null;
  return { id: v.id, name: v.name, role: v.role as Role };
}

function folderOf(v: unknown): Folder | null {
  if (!isObj(v) || !isStr(v.id) || !isNullableStr(v.parentId) || !isStr(v.name)) return null;
  if (typeof v.sortOrder !== 'number') return null;
  return { id: v.id, parentId: v.parentId, name: v.name, sortOrder: v.sortOrder };
}

/**
 * A host as listed or created. A list host carries its resolved
 * environment; a created or renamed host does not, and gets null until the
 * list is read again.
 */
function hostOf(v: unknown): Host | null {
  if (!isObj(v) || !isStr(v.id) || !isNullableStr(v.folderId) || !isStr(v.name)) return null;
  let environment: Environment | null = null;
  if (v.environment !== undefined) {
    if (!isObj(v.environment)) return null;
    const value = v.environment.value;
    if (value !== null && !(isStr(value) && environments.includes(value))) return null;
    environment = value as Environment | null;
  }
  return { id: v.id, folderId: v.folderId, name: v.name, environment };
}

function smartFolderOf(v: unknown): SmartFolder | null {
  if (!isObj(v) || !isStr(v.id) || !isStr(v.name)) return null;
  return { id: v.id, name: v.name, corrupt: v.corrupt === true };
}

function isHostPage(data: unknown): data is { hosts: unknown[]; next: string | null } {
  return listOf('hosts', hostOf)(data) && isNullableStr((data as Obj).next);
}

function mapped<T, U>(res: ApiResult<T>, f: (data: T) => U): ApiResult<U> {
  return res.ok ? { ...res, data: f(res.data) } : res;
}

/** Encodes an ID for a path; '', '.' and '..' would change the path itself. */
export function enc(id: string): string {
  if (id === '' || id === '.' || id === '..') throw new Error('not a valid ID');
  return encodeURIComponent(id);
}
const base = (ws: string) => `/api/workspaces/${enc(ws)}`;

export async function listWorkspaces(api: Api): Promise<ApiResult<Workspace[]>> {
  const res = await api.send('GET', '/api/workspaces', undefined, listOf('workspaces', workspaceOf));
  return mapped(res, (d) => (d.workspaces as unknown[]).map((v) => workspaceOf(v)!));
}

export async function listFolders(api: Api, ws: string): Promise<ApiResult<Folder[]>> {
  const res = await api.send('GET', `${base(ws)}/folders`, undefined, listOf('folders', folderOf));
  return mapped(res, (d) => (d.folders as unknown[]).map((v) => folderOf(v)!));
}

function toPage(d: { hosts: unknown[]; next: string | null }): HostPage {
  return { hosts: d.hosts.map((v) => hostOf(v)!), next: d.next };
}

export async function listHosts(
  api: Api,
  ws: string,
  group: HostGroup,
  cursor: string | null,
): Promise<ApiResult<HostPage>> {
  const q = new URLSearchParams();
  if ('folder' in group) q.set('folder', group.folder);
  else q.set('unfiled', 'true');
  q.set('limit', String(hostPageSize));
  if (cursor) q.set('cursor', cursor);
  return mapped(await api.send('GET', `${base(ws)}/hosts?${q}`, undefined, isHostPage), toPage);
}

export async function listSmartFolders(api: Api, ws: string): Promise<ApiResult<SmartFolder[]>> {
  const res = await api.send('GET', `${base(ws)}/smart-folders`, undefined, listOf('smartFolders', smartFolderOf));
  return mapped(res, (d) => (d.smartFolders as unknown[]).map((v) => smartFolderOf(v)!));
}

export async function smartFolderHosts(
  api: Api,
  ws: string,
  id: string,
  cursor: string | null,
): Promise<ApiResult<HostPage>> {
  const q = new URLSearchParams({ limit: String(hostPageSize) });
  if (cursor) q.set('cursor', cursor);
  const path = `${base(ws)}/smart-folders/${enc(id)}/hosts?${q}`;
  return mapped(await api.send('GET', path, undefined, isHostPage), toPage);
}

function single<T>(item: (v: unknown) => T | null) {
  return (data: unknown): data is T => item(data) !== null;
}

export function createFolder(api: Api, ws: string, name: string, parentId: string | null) {
  return api.send('POST', `${base(ws)}/folders`, { name, parentId }, single(folderOf));
}

export function renameFolder(api: Api, ws: string, id: string, name: string) {
  return api.send('PATCH', `${base(ws)}/folders/${enc(id)}`, { name }, single(folderOf));
}

export function deleteFolder(api: Api, ws: string, id: string) {
  return api.send<undefined>('DELETE', `${base(ws)}/folders/${enc(id)}`);
}

export async function createHost(api: Api, ws: string, name: string, folderId: string | null) {
  return mapped(await api.send('POST', `${base(ws)}/hosts`, { name, folderId }, single(hostOf)), (d) => hostOf(d)!);
}

export async function renameHost(api: Api, ws: string, id: string, name: string) {
  return mapped(await api.send('PATCH', `${base(ws)}/hosts/${enc(id)}`, { name }, single(hostOf)), (d) => hostOf(d)!);
}

export function deleteHost(api: Api, ws: string, id: string) {
  return api.send<undefined>('DELETE', `${base(ws)}/hosts/${enc(id)}`);
}

/** Moves a host into a folder, or out of any folder with null. */
export async function moveHost(api: Api, ws: string, id: string, folderId: string | null) {
  const path = `${base(ws)}/hosts/${enc(id)}/move`;
  return mapped(await api.send('POST', path, { folderId }, single(hostOf)), (d) => hostOf(d)!);
}

/** Moves a folder, with its subtree, under another folder, or to the top level with null. */
export function moveFolder(api: Api, ws: string, id: string, parentId: string | null) {
  return api.send('POST', `${base(ws)}/folders/${enc(id)}/move`, { parentId }, single(folderOf));
}

/** The keys a folder or host inherits, in the order the UI lists them. */
export const settingKeys = [
  'environment',
  'ssh_credential_profile',
  'bmc_credential_profile',
  'jump_host',
  'ssh_user',
  'ssh_port',
  'default_tags',
] as const;

export type SettingKey = (typeof settingKeys)[number];

/** One resolved setting as the server resolved it, with where it comes from. */
export interface ResolvedSetting {
  value: unknown;
  source: 'default' | 'folder' | 'host';
  folderId: string | null;
  /** For profile keys: the profile's name, null when unset or unknown. */
  name: string | null;
}

export type ResolvedSettings = Record<SettingKey, ResolvedSetting>;

const sources: readonly string[] = ['default', 'folder', 'host'];

function resolvedOf(v: unknown): ResolvedSetting | null {
  if (!isObj(v) || !isStr(v.source) || !sources.includes(v.source) || !('value' in v)) return null;
  if (v.folderId !== undefined && !isStr(v.folderId)) return null;
  if (v.name !== undefined && !isNullableStr(v.name)) return null;
  return {
    value: v.value,
    source: v.source as ResolvedSetting['source'],
    folderId: isStr(v.folderId) ? v.folderId : null,
    name: isStr(v.name) ? v.name : null,
  };
}

function resolvedSettingsOf(data: unknown): ResolvedSettings | null {
  if (!isObj(data) || !isObj(data.resolved)) return null;
  const out: Partial<ResolvedSettings> = {};
  for (const key of settingKeys) {
    const r = resolvedOf(data.resolved[key]);
    if (!r) return null;
    out[key] = r;
  }
  return out as ResolvedSettings;
}

/** A folder's or host's resolved settings, as the server resolves them. */
export async function resolvedSettings(api: Api, ws: string, item: { folder: string } | { host: string }) {
  const path = 'folder' in item ? `folders/${enc(item.folder)}` : `hosts/${enc(item.host)}`;
  const res = await api.send('GET', `${base(ws)}/${path}/settings`, undefined, single(resolvedSettingsOf));
  return mapped(res, (d) => resolvedSettingsOf(d)!);
}

/** Whether a role may create, rename, delete and move. The server decides; this only hides controls. */
export function canEdit(role: Role): boolean {
  return role === 'admin' || role === 'operator';
}
