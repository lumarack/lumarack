// Typed calls for the workspace screens. Every answer is checked for the
// fields the UI reads; IDs in paths are always encoded.
import type { Api, ApiResult } from '../api';
import type { Environment } from '../types';

export type Role = 'admin' | 'operator' | 'viewer';

export interface Workspace {
  id: string;
  name: string;
  role: Role;
  /** True for a member scoped to folders: the role is their base role (T10.1c). */
  limited?: boolean;
  /** Whether rbac grants the caller run_fleet here (T9.3c); the server decides each run. */
  runFleet: boolean;
}

export interface Folder {
  id: string;
  parentId: string | null;
  name: string;
  sortOrder: number;
  /** In a scoped member's tree: a folder above their grants, shown only as the way down (T10.1). */
  ancestorOnly?: boolean;
}

export interface Host {
  id: string;
  folderId: string | null;
  name: string;
  /** The resolved environment; null when no level sets one. */
  environment: Environment | null;
  /** The icon the user chose and the one detected from the SSH server (host-icons.ts). */
  icon?: string;
  detectedIcon?: string;
  /** How the host can be reached, from a list; absent otherwise (a host just written). */
  endpoints?: EndpointRef[];
}

/** An endpoint as a host list names it. */
export type EndpointRef = Pick<Endpoint, 'id' | 'kind' | 'address' | 'port'>;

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
  if (!isObj(v) || !isStr(v.id) || !isStr(v.name)) return null;
  const limited = v.scope === 'folders';
  // A scoped member's base role may be none, which the server may send as 'none' or leave out.
  const role = limited && (v.role === undefined || v.role === 'none') ? 'viewer' : v.role;
  if (!isStr(role) || !roles.includes(role)) return null;
  return { id: v.id, name: v.name, role: role as Role, limited, runFleet: v.runFleet === true };
}

function folderOf(v: unknown): Folder | null {
  if (!isObj(v) || !isStr(v.id) || !isNullableStr(v.parentId) || !isStr(v.name)) return null;
  if (typeof v.sortOrder !== 'number') return null;
  const out: Folder = { id: v.id, parentId: v.parentId, name: v.name, sortOrder: v.sortOrder };
  if (v.ancestorOnly === true) out.ancestorOnly = true;
  return out;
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
  const out: Host = { id: v.id, folderId: v.folderId, name: v.name, environment };
  if (isStr(v.icon) && v.icon) out.icon = v.icon;
  if (isStr(v.detectedIcon) && v.detectedIcon) out.detectedIcon = v.detectedIcon;
  if (v.endpoints !== undefined) {
    if (!Array.isArray(v.endpoints)) return null;
    const refs = v.endpoints.map(endpointRefOf);
    if (refs.some((e) => e === null)) return null;
    out.endpoints = refs as EndpointRef[];
  }
  return out;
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
  limit = hostPageSize,
): Promise<ApiResult<HostPage>> {
  const q = new URLSearchParams();
  if ('folder' in group) q.set('folder', group.folder);
  else q.set('unfiled', 'true');
  q.set('limit', String(limit));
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
  limit = hostPageSize,
): Promise<ApiResult<HostPage>> {
  const q = new URLSearchParams({ limit: String(limit) });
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

/** An endpoint of a host created with its setup. Port 0 is the kind's default. */
export interface NewEndpoint extends RemoteSettings {
  kind: EndpointKind;
  address: string;
  port: number;
  driver: string;
}

/** A host to create with its endpoints, own tags and own settings in one request (U1). */
export interface HostSetup {
  name: string;
  folderId: string | null;
  notes?: string;
  endpoints: NewEndpoint[];
  tags: string[];
  /** Only the keys the host sets itself; an absent key inherits. */
  settings: OwnSettings;
  /** Take "name (copy)" when the name is taken. */
  asCopy?: boolean;
  /** An ID of host-icons.ts; absent for the detected or default icon. */
  icon?: string;
  /** Logins stored and assigned with the host; their secrets go out once and never come back. */
  logins?: (LoginInput & { endpoint?: number })[];
}

/** A login to store: a password or key typed here, or a key the server makes. */
export interface LoginInput {
  kind: 'ssh' | 'bmc' | 'vnc';
  username?: string;
  secretType?: 'password' | 'private_key';
  secret?: string;
  /** Of a key file that has one; keepLocked stores the file still locked with it. */
  passphrase?: string;
  keepLocked?: boolean;
  generate?: string;
  /** Assign it to the host's folder instead of the host. */
  forFolder?: boolean;
}

/** What assigns a login to a host: a new one, a stored one, or none of its own (inherit). */
export type LoginChange = (LoginInput | { kind: LoginInput['kind']; profileId: string; forFolder?: boolean } | { kind: LoginInput['kind']; inherit: true }) & {
  /** The VNC endpoint, and the consent to use its password on a path that does not prove the server. */
  endpointId?: string;
  unverified?: boolean;
};

export async function setHostLogin(api: Api, ws: string, host: string, change: LoginChange): Promise<ApiResult<Settings>> {
  return mapped(await api.send('PUT', `${base(ws)}/hosts/${enc(host)}/login`, change, single(settingsOf)), (d) => settingsOf(d)!);
}

/** accepted and refused are the device's answer; unclear says nothing about the login. */
export interface LoginTest {
  result: 'accepted' | 'refused' | 'unclear';
  message: string;
}

/** Tries a login on an endpoint, once, and saves nothing. */
export function testLogin(
  api: Api,
  ws: string,
  host: string,
  endpoint: string,
  input: { kind: LoginInput['kind']; username: string; secretType: 'password' | 'private_key'; secret: string; passphrase?: string; unverified?: boolean },
): Promise<ApiResult<LoginTest>> {
  const ok = (d: unknown): d is LoginTest =>
    isObj(d) && (d.result === 'accepted' || d.result === 'refused' || d.result === 'unclear') && isStr(d.message);
  return api.send('POST', `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(endpoint)}/login-test`, input, ok);
}

export interface CreatedHost {
  id: string;
  folderId: string | null;
  name: string;
  endpoints: Endpoint[];
}

function createdHostOf(v: unknown): CreatedHost | null {
  if (!isObj(v) || !isStr(v.id) || !isNullableStr(v.folderId ?? null) || !isStr(v.name)) return null;
  // A host created without endpoints is answered without the list.
  if (v.endpoints !== undefined && !Array.isArray(v.endpoints)) return null;
  const endpoints = ((v.endpoints as unknown[] | undefined) ?? []).map(endpointOf);
  if (endpoints.some((e) => e === null)) return null;
  return { id: v.id, folderId: (v.folderId as string | undefined) ?? null, name: v.name, endpoints: endpoints as Endpoint[] };
}

/**
 * Creates a host with its endpoints, tags and settings: all or nothing.
 * Empty lists and settings are left out, so the server creates a plain
 * host the way the tree always has.
 */
export async function createHostSetup(api: Api, ws: string, s: HostSetup) {
  const body: Record<string, unknown> = { name: s.name, folderId: s.folderId };
  if (s.notes) body.notes = s.notes;
  if (s.asCopy) body.asCopy = true;
  if (s.icon) body.icon = s.icon;
  if (s.endpoints.length > 0) body.endpoints = s.endpoints;
  if (s.tags.length > 0) body.tags = s.tags;
  if (Object.keys(s.settings).length > 0) body.settings = s.settings;
  if (s.logins?.length) body.logins = s.logins;
  return mapped(await api.send('POST', `${base(ws)}/hosts`, body, single(createdHostOf)), (d) => createdHostOf(d)!);
}

/** What trying an endpoint found: for SSH, the host key it offered, which is not saved. */
export interface ConnectionTest {
  fingerprint: string;
  keyType: string;
  /** Hosts whose confirmed key is this one, or whose address this is under another key. */
  sameKeyAs: string[];
  otherKeyThan: string[];
}

/** Connects to an endpoint that is not saved yet, without credentials or pins (R0.10). */
export async function testConnection(
  api: Api,
  ws: string,
  input: { kind: 'ssh' | 'bmc' | 'https'; address: string; port: number; jumpHostId: string },
): Promise<ApiResult<ConnectionTest>> {
  const names = (v: unknown) => (Array.isArray(v) ? v.filter(isStr).slice(0, 20) : []);
  return mapped(await api.send('POST', `${base(ws)}/connection-test`, input, isObj), (d) => ({
    fingerprint: isStr(d.fingerprint) ? d.fingerprint : '',
    keyType: isStr(d.keyType) ? d.keyType : '',
    sameKeyAs: names(d.sameKeyAs),
    otherKeyThan: names(d.otherKeyThan),
  }));
}

export async function renameHost(api: Api, ws: string, id: string, name: string) {
  return mapped(await api.send('PATCH', `${base(ws)}/hosts/${enc(id)}`, { name }, single(hostOf)), (d) => hostOf(d)!);
}

/** A duplicated host; skippedProfiles when credential profiles were not copied (only admins may assign them). */
export interface DuplicatedHost extends CreatedHost {
  skippedProfiles: boolean;
  /** The jump host was not copied: this member may not choose it. */
  skippedJumpHost?: boolean;
}

export type BulkAction = 'move' | 'tags' | 'environment' | 'sshProfile' | 'bmcProfile' | 'delete';

/** One change to apply to every listed host (R0.10). */
export interface BulkRequest {
  hosts: string[];
  action: BulkAction;
  /** move: a folder ID, or null for outside any folder. */
  folderId?: string | null;
  addTags?: string[];
  removeTags?: string[];
  /** environment and profiles: '' inherits. */
  value?: string;
  /** "prod" when prod hosts are deleted, and the hosts it was typed for. */
  confirm?: string;
  prod?: string[];
}

/** One host of a preview or a result; name is '' for a host the caller cannot see. */
export interface BulkHost {
  id: string;
  name: string;
  environment: string;
  /** Why it is, or would be, left as it is. */
  error: string;
}

function bulkHostOf(v: unknown): BulkHost | null {
  if (!isObj(v) || !isStr(v.id) || !isStr(v.name)) return null;
  return { id: v.id, name: v.name, environment: isStr(v.environment) ? v.environment : '', error: isStr(v.error) ? v.error : '' };
}

export async function bulkHosts(api: Api, ws: string, step: 'preview' | 'apply', body: BulkRequest): Promise<ApiResult<BulkHost[]>> {
  const res = await api.send('POST', `${base(ws)}/hosts/bulk/${step}`, body, listOf('hosts', bulkHostOf));
  return mapped(res, (d) => (d.hosts as unknown[]).map((v) => bulkHostOf(v)!));
}

/** The caller's own favourite and recently opened hosts, those still visible. */
export interface Shortcuts {
  favorites: Host[];
  recent: Host[];
}

export async function listShortcuts(api: Api, ws: string): Promise<ApiResult<Shortcuts>> {
  const favorites = listOf('favorites', hostOf);
  const recent = listOf('recent', hostOf);
  const ok = (d: unknown): d is { favorites: unknown[]; recent: unknown[] } => favorites(d) && recent(d);
  const res = await api.send('GET', `${base(ws)}/favorites`, undefined, ok);
  return mapped(res, (d) => ({ favorites: d.favorites.map((v) => hostOf(v)!), recent: d.recent.map((v) => hostOf(v)!) }));
}

export function setFavorite(api: Api, ws: string, id: string, on: boolean) {
  return api.send<undefined>(on ? 'PUT' : 'DELETE', `${base(ws)}/favorites/${enc(id)}`);
}

export function clearRecent(api: Api, ws: string) {
  return api.send<undefined>('DELETE', `${base(ws)}/recent`);
}

export function addRecent(api: Api, ws: string, id: string) {
  return api.send<undefined>('POST', `${base(ws)}/recent`, { hostId: id });
}

/** Copies a host in place as "name (copy)", with its endpoints, tags and settings but no host key or TLS pin. */
export async function duplicateHost(api: Api, ws: string, id: string) {
  const path = `${base(ws)}/hosts/${enc(id)}/duplicate`;
  return mapped(await api.send('POST', path, undefined, single(createdHostOf)), (d): DuplicatedHost => ({
    ...createdHostOf(d)!,
    skippedProfiles: (d as { skippedProfiles?: unknown }).skippedProfiles === true,
      skippedJumpHost: (d as { skippedJumpHost?: unknown }).skippedJumpHost === true,
  }));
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
  'terminal_font_size',
  'host_stats',
  'shell_prompt',
  'bmc_actions',
] as const;

export type SettingKey = (typeof settingKeys)[number];

/** One resolved setting as the server resolved it, with where it comes from. */
export interface ResolvedSetting {
  value: unknown;
  source: 'default' | 'workspace' | 'folder' | 'host';
  folderId: string | null;
  /** For source folder: the folder's names from the top level down. */
  path: string[];
  /** For profile keys: the profile's name, null when unset or unknown. */
  name: string | null;
  /** The folder it comes from lies above the member's grants (T10.1). */
  sourceHidden?: boolean;
  /** The value is a jump host the member may not view (T10.1). */
  valueHidden?: boolean;
}

export type ResolvedSettings = Record<SettingKey, ResolvedSetting>;

const sources: readonly string[] = ['default', 'workspace', 'folder', 'host'];

function resolvedOf(v: unknown): ResolvedSetting | null {
  if (!isObj(v) || !isStr(v.source) || !sources.includes(v.source) || !('value' in v)) return null;
  if (v.folderId !== undefined && !isStr(v.folderId)) return null;
  if (v.name !== undefined && !isNullableStr(v.name)) return null;
  if (v.path !== undefined && !(Array.isArray(v.path) && v.path.every(isStr))) return null;
  return {
    value: v.value,
    source: v.source as ResolvedSetting['source'],
    folderId: isStr(v.folderId) ? v.folderId : null,
    path: Array.isArray(v.path) ? (v.path as string[]) : [],
    name: isStr(v.name) ? v.name : null,
    ...(v.sourceHidden === true ? { sourceHidden: true } : {}),
    ...(v.valueHidden === true ? { valueHidden: true } : {}),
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

/**
 * The terminal font size a host resolves (U1), or null when nothing sets
 * one or it cannot be read; the terminal then uses its default.
 */
export async function hostFontSize(api: Api, ws: string, host: string): Promise<number | null> {
  const res = await resolvedSettings(api, ws, { host });
  if (!res.ok) return null;
  const v = res.data.terminal_font_size.value;
  return typeof v === 'number' && Number.isInteger(v) && v >= 8 && v <= 32 ? v : null;
}

/** A folder's or host's own settings: only the keys it sets itself. */
export type OwnSettings = Partial<Record<SettingKey, unknown>>;

function ownSettingsOf(v: unknown): OwnSettings | null {
  if (!isObj(v)) return null;
  const out: OwnSettings = {};
  for (const [k, val] of Object.entries(v)) {
    if (!(settingKeys as readonly string[]).includes(k)) return null;
    if (val !== null && val !== undefined) out[k as SettingKey] = val;
  }
  return out;
}

export interface Settings {
  own: OwnSettings;
  resolved: ResolvedSettings;
}

function settingsOf(data: unknown): Settings | null {
  const resolved = resolvedSettingsOf(data);
  const own = isObj(data) ? ownSettingsOf(data.settings) : null;
  return resolved && own ? { own, resolved } : null;
}

type Item = { folder: string } | { host: string };
const itemPath = (ws: string, item: Item) =>
  `${base(ws)}/${'folder' in item ? `folders/${enc(item.folder)}` : `hosts/${enc(item.host)}`}/settings`;

/** A folder's or host's own and resolved settings. */
export async function getSettings(api: Api, ws: string, item: Item) {
  return mapped(await api.send('GET', itemPath(ws, item), undefined, single(settingsOf)), (d) => settingsOf(d)!);
}

/** Replaces a folder's or host's own settings; an absent key inherits. */
export async function putSettings(api: Api, ws: string, item: Item, own: OwnSettings) {
  return mapped(await api.send('PUT', itemPath(ws, item), own, single(settingsOf)), (d) => settingsOf(d)!);
}

export type EndpointKind = 'ssh' | 'bmc' | 'https' | 'vnc' | 'rdp';
export const endpointKinds: readonly EndpointKind[] = ['ssh', 'bmc', 'https', 'vnc', 'rdp'];
/** BMC drivers; '' lets discovery choose. Other kinds have no driver. */
export const bmcDrivers = ['', 'idrac', 'ilo', 'supermicro', 'redfish'] as const;

/** The drivers that can log in to a panel, each behind a switch per endpoint. */
export const loginDrivers: Record<string, string> = { idrac: 'iDRAC 8 and 9', ilo: 'iLO 5 and 6', supermicro: 'Supermicro X11 to X13' };

/** What of it was tried on real cards (docs/SUPPORT.md). */
export const loginTried: Record<string, string> = {
  idrac: 'Tried on one iDRAC 9 and one iDRAC 8. The virtual console of an iDRAC 8 does not work through Lumarack. An iDRAC 7 or older was not tried, and Lumarack does not log in to it by itself.',
  ilo: 'Not tried on a real iLO yet.',
  supermicro: 'The panel was tried on one Supermicro board, its console not yet.',
};

/** What only VNC and RDP endpoints have (R0.11): the path, and RDP's login name and sharing. */
export interface RemoteSettings {
  via?: 'network' | 'ssh';
  username?: string;
  domain?: string;
  share?: { drives?: boolean; printers?: boolean; clipboard?: boolean };
  /** VNC only (R0.12): the profile with the stored password, and an admin's consent to use it unverified. */
  credential?: string;
  credentialUnverified?: boolean;
}

export interface Endpoint extends RemoteSettings {
  id: string;
  kind: EndpointKind;
  address: string;
  port: number;
  driver: string;
  /** An untried driver may log in to this BMC with the stored login. */
  experimentalLogin?: true;
  /** The path a VNC endpoint's consent was given for: "ssh", "direct" or "jump:<host ID>". */
  credentialPath?: string;
  /** The key or certificate confirmed before the address or port changed: information, never trust. */
  former?: { fingerprint: string; address: string; port: number };
}

function remoteOf(v: Obj, kind: string): RemoteSettings | null {
  if (kind !== 'vnc' && kind !== 'rdp') return {};
  const out: RemoteSettings = { via: v.via === 'ssh' ? 'ssh' : 'network' };
  if (v.via !== undefined && v.via !== 'ssh' && v.via !== 'network') return null;
  if (kind === 'vnc') {
    if (v.credential !== undefined && !isStr(v.credential)) return null;
    if (v.credential) out.credential = v.credential as string;
    if (v.credentialUnverified === true) out.credentialUnverified = true;
    return out;
  }
  if ((v.username !== undefined && !isStr(v.username)) || (v.domain !== undefined && !isStr(v.domain))) return null;
  if (v.username) out.username = v.username as string;
  if (v.domain) out.domain = v.domain as string;
  const s = isObj(v.share) ? v.share : {};
  out.share = { drives: s.drives === true, printers: s.printers === true, clipboard: s.clipboard === true };
  return out;
}

function formerOf(f: unknown): Pick<Endpoint, 'former'> {
  if (!isObj(f) || !isStr(f.fingerprint) || !isStr(f.address) || typeof f.port !== 'number') return {};
  return { former: { fingerprint: f.fingerprint, address: f.address, port: f.port } };
}

function endpointOf(v: unknown): Endpoint | null {
  if (!isObj(v) || !isStr(v.id) || !isStr(v.kind) || !(endpointKinds as readonly string[]).includes(v.kind)) return null;
  const driver = v.driver ?? '';
  if (!isStr(v.address) || typeof v.port !== 'number' || !isStr(driver)) return null;
  const remote = remoteOf(v, v.kind);
  if (!remote) return null;
  const path = v.kind === 'vnc' && isStr(v.credentialPath) && v.credentialPath ? { credentialPath: v.credentialPath } : {};
  return { id: v.id, kind: v.kind as EndpointKind, address: v.address, port: v.port, driver, ...(v.experimentalLogin === true ? { experimentalLogin: true as const } : {}), ...remote, ...path, ...formerOf(v.former) };
}

function endpointRefOf(v: unknown): EndpointRef | null {
  const e = isObj(v) ? endpointOf({ ...v, driver: '' }) : null;
  return e && { id: e.id, kind: e.kind, address: e.address, port: e.port };
}

export interface HostDetail {
  host: Host & { notes: string; ownTags: string[]; inheritedTags: ResolvedSetting };
  endpoints: Endpoint[];
}

function hostDetailOf(data: unknown): HostDetail | null {
  if (!isObj(data) || !isObj(data.host) || !Array.isArray(data.endpoints)) return null;
  const h = data.host;
  const core = hostOf(h);
  if (!core || !isStr(h.notes) || !isObj(h.tags) || !Array.isArray(h.tags.own) || !h.tags.own.every(isStr)) return null;
  const inherited = resolvedOf(h.tags.inherited);
  const endpoints = data.endpoints.map(endpointOf);
  if (!inherited || endpoints.some((e) => e === null)) return null;
  return {
    host: { ...core, notes: h.notes, ownTags: h.tags.own as string[], inheritedTags: inherited },
    endpoints: endpoints as Endpoint[],
  };
}

/** A host with its notes, tags and endpoints. */
export async function getHost(api: Api, ws: string, id: string) {
  const res = await api.send('GET', `${base(ws)}/hosts/${enc(id)}`, undefined, single(hostDetailOf));
  return mapped(res, (d) => hostDetailOf(d)!);
}

export async function setHostNotes(api: Api, ws: string, id: string, notes: string) {
  const res = await api.send('PATCH', `${base(ws)}/hosts/${enc(id)}`, { notes }, single(hostOf));
  return mapped(res, (d) => hostOf(d)!);
}

/** Sets the host's icon; '' goes back to the detected or default one. */
export async function setHostIcon(api: Api, ws: string, id: string, icon: string) {
  const res = await api.send('PATCH', `${base(ws)}/hosts/${enc(id)}`, { icon }, single(hostOf));
  return mapped(res, (d) => hostOf(d)!);
}

/** Replaces a host's own tags, each key:value. */
export async function setHostTags(api: Api, ws: string, id: string, tags: string[]) {
  const ok = (d: unknown): d is { tags: string[] } => isObj(d) && Array.isArray(d.tags) && d.tags.every(isStr);
  return mapped(await api.send('PUT', `${base(ws)}/hosts/${enc(id)}/tags`, { tags }, ok), (d) => d.tags);
}

export interface EndpointInput extends RemoteSettings {
  address: string;
  port: number;
  driver: string;
  /** Only when editing, and only for those who may change it. */
  experimentalLogin?: boolean;
}

export async function createEndpoint(api: Api, ws: string, host: string, kind: EndpointKind, input: EndpointInput) {
  const path = `${base(ws)}/hosts/${enc(host)}/endpoints`;
  return mapped(await api.send('POST', path, { kind, ...input }, single(endpointOf)), (d) => endpointOf(d)!);
}

export async function updateEndpoint(api: Api, ws: string, host: string, id: string, input: EndpointInput) {
  const path = `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(id)}`;
  return mapped(await api.send('PATCH', path, input, single(endpointOf)), (d) => endpointOf(d)!);
}

/** Lets Lumarack log in to a BMC by itself, and changes nothing else. */
export async function turnOnBmcLogin(api: Api, ws: string, host: string, id: string) {
  const path = `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(id)}`;
  return mapped(await api.send('PATCH', path, { experimentalLogin: true }, single(endpointOf)), (d) => endpointOf(d)!);
}

export function deleteEndpoint(api: Api, ws: string, host: string, id: string) {
  return api.send<undefined>('DELETE', `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(id)}`);
}

/** A credential profile as the detail panel needs it: never a secret. */
export interface ProfileName {
  id: string;
  name: string;
  kind: 'ssh' | 'bmc' | 'vnc';
}

function profileNameOf(v: unknown): ProfileName | null {
  if (!isObj(v) || !isStr(v.id) || !isStr(v.name) || (v.kind !== 'ssh' && v.kind !== 'bmc' && v.kind !== 'vnc')) return null;
  return { id: v.id, name: v.name, kind: v.kind };
}

/** The workspace's credential profiles, keeping only ID, name and kind. */
export async function listProfileNames(api: Api, ws: string): Promise<ApiResult<ProfileName[]>> {
  const res = await api.send('GET', `${base(ws)}/credential-profiles`, undefined, listOf('profiles', profileNameOf));
  return mapped(res, (d) => (d.profiles as unknown[]).map((v) => profileNameOf(v)!));
}

/** Whether a role may create, rename, delete and move. The server decides; this only hides controls. */
export function canEdit(role: Role): boolean {
  return role === 'admin' || role === 'operator';
}

/** Whether a role has power: power actions and virtual media. The server decides; this only hides controls. */
export function canPower(role: Role): boolean {
  return role === 'admin' || role === 'operator';
}

/** Hosts the fleet table lists at most: one page (T5.2 Decision 3). */
export const fleetLimit = 1000;

/** The first fleetLimit hosts of a folder's whole subtree, through the filter engine. */
export async function subtreeHosts(api: Api, ws: string, folder: string): Promise<ApiResult<HostPage>> {
  const body = { filter: { field: 'folder', op: 'under', value: folder } };
  return mapped(await api.send('POST', `${base(ws)}/hosts/filter?limit=${fleetLimit}`, body, isHostPage), toPage);
}

/** A page of the hosts that match a filter of the server's filter engine, or of all hosts for null. */
export async function filterHosts(api: Api, ws: string, filter: object | null, cursor: string | null, limit: number): Promise<ApiResult<HostPage>> {
  const q = new URLSearchParams({ limit: String(limit) });
  if (cursor) q.set('cursor', cursor);
  const res = filter
    ? await api.send('POST', `${base(ws)}/hosts/filter?${q}`, { filter }, isHostPage)
    : await api.send('GET', `${base(ws)}/hosts?${q}`, undefined, isHostPage);
  return mapped(res, toPage);
}

/** An SSH host key as the server describes it: never the key itself. */
export interface KeyInfo {
  type: string;
  fingerprint: string;
  at: string;
  /** The user who observed or pinned it; byName is shown to admins only. */
  by: string;
  byName: string | null;
}

/** none, pinned, pending (no pin yet) or changed (a new key beside a different pin). */
export type KeyState = 'none' | 'pinned' | 'pending' | 'changed';
const keyStates: readonly string[] = ['none', 'pinned', 'pending', 'changed'];

/** An SSH endpoint's host keys, and what goes to the device once a key is pinned (T45). */
export interface HostKey {
  address: string;
  port: number;
  state: KeyState;
  pinned: KeyInfo | null;
  pending: KeyInfo | null;
  sshProfile: { id: string; name: string; username: string } | null;
  sshUser: string;
  /** Jump hosts in front of the host, nearest first. */
  jumpChain: { id: string; name: string }[];
  jumpChainRefused: boolean;
  /** The waiting key was read through other jump hosts than the host now uses; fetch it again. */
  chainChanged: boolean;
}

function keyInfoOf(v: unknown): KeyInfo | null | undefined {
  if (v === null) return null;
  if (!isObj(v) || !isStr(v.type) || !isStr(v.fingerprint) || !isStr(v.at) || !isStr(v.by)) return undefined;
  if (v.byName !== undefined && !isStr(v.byName)) return undefined;
  return { type: v.type, fingerprint: v.fingerprint, at: v.at, by: v.by, byName: (v.byName as string | undefined) ?? null };
}

function hostKeyOf(v: unknown): HostKey | null {
  if (!isObj(v) || !isStr(v.address) || typeof v.port !== 'number' || !isStr(v.state) || !keyStates.includes(v.state)) return null;
  const pinned = keyInfoOf(v.pinned);
  const pending = keyInfoOf(v.pending);
  if (pinned === undefined || pending === undefined || !isStr(v.sshUser) || typeof v.jumpChainRefused !== 'boolean') return null;
  if (typeof v.chainChanged !== 'boolean') return null;
  const p = v.sshProfile;
  if (p !== null && !(isObj(p) && isStr(p.id) && isStr(p.name) && isStr(p.username))) return null;
  if (!Array.isArray(v.jumpChain) || !v.jumpChain.every((j) => isObj(j) && isStr(j.id) && isStr(j.name))) return null;
  return {
    address: v.address,
    port: v.port,
    state: v.state as KeyState,
    pinned,
    pending,
    sshProfile: p === null ? null : { id: p.id as string, name: p.name as string, username: p.username as string },
    sshUser: v.sshUser,
    jumpChain: (v.jumpChain as Obj[]).map((j) => ({ id: j.id as string, name: j.name as string })),
    jumpChainRefused: v.jumpChainRefused,
    chainChanged: v.chainChanged,
  };
}

const keyPath = (ws: string, host: string, ep: string) => `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/host-key`;

export async function getHostKey(api: Api, ws: string, host: string, ep: string) {
  return mapped(await api.send('GET', keyPath(ws, host, ep), undefined, single(hostKeyOf)), (d) => hostKeyOf(d)!);
}

/** Pins the waiting key, only if its fingerprint is still the one shown (admins). */
export function confirmHostKey(api: Api, ws: string, host: string, ep: string, fingerprint: string) {
  return api.send<undefined>('POST', `${keyPath(ws, host, ep)}/confirm`, { fingerprint });
}

/** Removes the pinned and waiting keys (admins). */
export function resetHostKey(api: Api, ws: string, host: string, ep: string) {
  return api.send<undefined>('DELETE', keyPath(ws, host, ep));
}

/** Reads the device's key, through its jump hosts, without logging in. */
export function fetchHostKey(api: Api, ws: string, host: string, ep: string) {
  const ok = (d: unknown): d is { fingerprint: string; keyType: string; state: string } =>
    isObj(d) && isStr(d.fingerprint) && isStr(d.keyType) && isStr(d.state);
  return api.send('POST', `${keyPath(ws, host, ep)}/scan`, undefined, ok);
}

/** A BMC or HTTPS endpoint's certificate as the server describes it: never a key or a secret. */
export interface CertInfo {
  /** The pin: SHA-256 of the certificate's public key (SPKI). */
  fingerprint: string;
  /** The certificate's own SHA-256, for comparison with the device's UI only. */
  certSha256: string;
  subject: string;
  issuer: string;
  serial: string;
  notBefore: string;
  notAfter: string;
  keyType: string;
  /** modern (TLS 1.2 and 1.3) or legacy (TLS 1.0 and older suites), as the device needed. */
  profile: 'modern' | 'legacy';
  version: string;
  suite: string;
  at: string;
  /** The user who observed or pinned it; byName is shown to admins only. */
  by: string;
  byName: string | null;
  /** Names this exact record; a confirm sends it back, so a certificate observed again is never pinned unseen. */
  revision: string;
}

/** A BMC or HTTPS endpoint's certificates, and the credential that goes to the device once one is pinned (T45). */
export interface TLSPin {
  kind: string;
  driver: string;
  address: string;
  port: number;
  state: KeyState;
  pinned: CertInfo | null;
  pending: CertInfo | null;
  bmcProfile: { id: string; name: string; username: string } | null;
}

function certInfoOf(v: unknown): CertInfo | null | undefined {
  if (v === null) return null;
  if (!isObj(v)) return undefined;
  const strs = ['fingerprint', 'certSha256', 'subject', 'issuer', 'serial', 'notBefore', 'notAfter', 'keyType', 'version', 'suite', 'at', 'by', 'revision'] as const;
  if (!strs.every((k) => isStr(v[k])) || (v.profile !== 'modern' && v.profile !== 'legacy')) return undefined;
  if (v.byName !== undefined && !isStr(v.byName)) return undefined;
  const s = (k: (typeof strs)[number]) => v[k] as string;
  return {
    fingerprint: s('fingerprint'),
    certSha256: s('certSha256'),
    subject: s('subject'),
    issuer: s('issuer'),
    serial: s('serial'),
    notBefore: s('notBefore'),
    notAfter: s('notAfter'),
    keyType: s('keyType'),
    profile: v.profile,
    version: s('version'),
    suite: s('suite'),
    at: s('at'),
    by: s('by'),
    revision: s('revision'),
    byName: (v.byName as string | undefined) ?? null,
  };
}

function tlsPinOf(v: unknown): TLSPin | null {
  if (!isObj(v) || !isStr(v.kind) || !isStr(v.driver) || !isStr(v.address) || typeof v.port !== 'number') return null;
  if (!isStr(v.state) || !keyStates.includes(v.state)) return null;
  const pinned = certInfoOf(v.pinned);
  const pending = certInfoOf(v.pending);
  if (pinned === undefined || pending === undefined) return null;
  const p = v.bmcProfile;
  if (p !== null && !(isObj(p) && isStr(p.id) && isStr(p.name) && isStr(p.username))) return null;
  return {
    kind: v.kind,
    driver: v.driver,
    address: v.address,
    port: v.port,
    state: v.state as KeyState,
    pinned,
    pending,
    bmcProfile: p === null ? null : { id: p.id as string, name: p.name as string, username: p.username as string },
  };
}

const pinPath = (ws: string, host: string, ep: string) => `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/tls-pin`;

export async function getTLSPin(api: Api, ws: string, host: string, ep: string) {
  return mapped(await api.send('GET', pinPath(ws, host, ep), undefined, single(tlsPinOf)), (d) => tlsPinOf(d)!);
}

/** Pins the waiting certificate, only if it is still exactly the one shown (admins). */
export function confirmTLSPin(api: Api, ws: string, host: string, ep: string, shown: CertInfo) {
  return api.send<undefined>('POST', `${pinPath(ws, host, ep)}/confirm`, { fingerprint: shown.fingerprint, revision: shown.revision });
}

/** Removes the pinned and waiting certificates (admins). */
export function resetTLSPin(api: Api, ws: string, host: string, ep: string) {
  return api.send<undefined>('DELETE', pinPath(ws, host, ep));
}

/** Reads the device's certificate without sending a request. */
export function fetchCertificate(api: Api, ws: string, host: string, ep: string) {
  const ok = (d: unknown): d is { fingerprint: string; profile: string; version: string; suite: string; state: string } =>
    isObj(d) && isStr(d.fingerprint) && isStr(d.profile) && isStr(d.version) && isStr(d.suite) && isStr(d.state);
  return api.send('POST', `${pinPath(ws, host, ep)}/scan`, undefined, ok);
}

/** The WebSocket path of an SSH endpoint's terminal (T3.2a); connect only. */
export const terminalPath = (ws: string, host: string, ep: string) =>
  `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/terminal`;

/**
 * A single-use ticket URL that opens a BMC or HTTPS endpoint's panel on its
 * own origin (T4.2); connect only. The server builds the URL; it is valid
 * for 30 seconds.
 */
export function bmcTicket(api: Api, ws: string, host: string, ep: string) {
  const ok = (d: unknown): d is { url: string } => isObj(d) && isStr(d.url) && /^https?:\/\//.test(d.url);
  return api.send('POST', `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/bmc-ticket`, undefined, ok);
}

/** Desktop (T8.D2): the app opens the panel in the default browser and answers no URL. */
export function bmcPanelDesktop(api: Api, ws: string, host: string, ep: string) {
  const ok = (d: unknown): d is { opened: true } => isObj(d) && d.opened === true;
  return api.send('POST', `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/bmc-ticket`, undefined, ok);
}

/**
 * Open directly (R0.19): the server writes it down and answers the card's
 * own address, which the browser then opens without Lumarack; on desktop
 * the app opens it itself.
 */
export function bmcDirect(api: Api, ws: string, host: string, ep: string) {
  const ok = (d: unknown): d is { url?: string; opened?: true } =>
    isObj(d) && (d.opened === true || (isStr(d.url) && /^https:\/\/[^/?#@\s]+\/$/.test(d.url)));
  return api.send('POST', `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/bmc-direct`, undefined, ok);
}

/** How Lumarack's own last login to a card went. reason is '' when it worked. */
export interface BmcLogin {
  known: boolean;
  reason: string;
  at: Date | null;
  until: Date | null;
}

export async function bmcLogin(api: Api, ws: string, host: string, ep: string) {
  const isTime = (v: unknown) => v === null || (isStr(v) && !Number.isNaN(Date.parse(v)));
  const ok = (d: unknown): d is { known: boolean; reason: string; at: string | null; until: string | null } =>
    isObj(d) && typeof d.known === 'boolean' && isStr(d.reason) && isTime(d.at) && isTime(d.until);
  const res = await api.send('GET', `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/bmc-login`, undefined, ok);
  const date = (v: string | null) => (v === null ? null : new Date(v));
  return mapped(res, (d): BmcLogin => ({ known: d.known, reason: d.reason, at: date(d.at), until: date(d.until) }));
}

/** Whether BMC power actions and virtual media are on where no folder or host says otherwise (R0.19). */
export async function getBmcActions(api: Api, ws: string) {
  return mapped(await api.send('GET', `${base(ws)}/bmc-actions`, undefined, isOn), (d) => d.on);
}

export async function setBmcActions(api: Api, ws: string, on: boolean) {
  return mapped(await api.send('PUT', `${base(ws)}/bmc-actions`, { on }, isOn), (d) => d.on);
}

const isOn = (d: unknown): d is { on: boolean } => isObj(d) && typeof d.on === 'boolean';

/** A running local port forward on desktop (T8.D2): 127.0.0.1:localPort to remoteHost:remotePort through an SSH endpoint. */
export interface PortForward {
  id: string;
  hostId: string;
  endpointId: string;
  localPort: number;
  remoteHost: string;
  remotePort: number;
  started: string;
  connections: number;
}

function portForwardOf(v: unknown): PortForward | null {
  if (!isObj(v) || !isStr(v.id) || !isStr(v.hostId) || !isStr(v.endpointId) || !isStr(v.remoteHost) || !isStr(v.started)) return null;
  const port = (n: unknown, min: number) => typeof n === 'number' && Number.isInteger(n) && n >= min && n <= 65535;
  if (!port(v.localPort, 1) || !port(v.remotePort, 1) || typeof v.connections !== 'number') return null;
  return {
    id: v.id,
    hostId: v.hostId,
    endpointId: v.endpointId,
    localPort: v.localPort as number,
    remoteHost: v.remoteHost,
    remotePort: v.remotePort as number,
    started: v.started,
    connections: v.connections,
  };
}

/** The caller's port forwards in the workspace (desktop only). */
export async function listForwards(api: Api, ws: string): Promise<ApiResult<PortForward[]>> {
  const res = await api.send('GET', `${base(ws)}/forwards`, undefined, listOf('forwards', portForwardOf));
  if (!res.ok) return res;
  return { ok: true, status: res.status, data: res.data.forwards.map((v) => portForwardOf(v)!) };
}

/** Starts a port forward; localPort 0 takes any free port. */
export async function openForward(
  api: Api,
  ws: string,
  host: string,
  ep: string,
  body: { localPort: number; remoteHost: string; remotePort: number },
): Promise<ApiResult<PortForward>> {
  const ok = (d: unknown): d is PortForward => portForwardOf(d) !== null;
  return api.send('POST', `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/forwards`, body, ok);
}

/** Stops one of the caller's port forwards. */
export function stopForward(api: Api, ws: string, id: string) {
  return api.send<undefined>('DELETE', `${base(ws)}/forwards/${enc(id)}`);
}

/** An endpoint's console lock (T4.3b2): who holds the BMC's single-user console, and since when. */
export interface ConsoleLock {
  inUse: boolean;
  /** Held by another tab or panel of the caller's own. */
  byYou: boolean;
  /** The holder's username; null when free or held by a former member. */
  holder: string | null;
  since: string | null;
}

function consoleLockOf(v: unknown): ConsoleLock | null {
  if (!isObj(v) || typeof v.inUse !== 'boolean' || typeof v.byYou !== 'boolean') return null;
  if (!isNullableStr(v.holder) || !isNullableStr(v.since)) return null;
  return { inUse: v.inUse, byYou: v.byYou, holder: v.holder, since: v.since };
}

const consolePath = (ws: string, host: string, ep: string) => `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(ep)}/console`;

/** Who holds the endpoint's console; connect only. */
export async function getConsoleLock(api: Api, ws: string, host: string, ep: string) {
  return mapped(await api.send('GET', consolePath(ws, host, ep), undefined, single(consoleLockOf)), (d) => consoleLockOf(d)!);
}

/** Ends the holder's console (admins); their panel stays open. */
export function releaseConsole(api: Api, ws: string, host: string, ep: string) {
  return api.send<undefined>('DELETE', consolePath(ws, host, ep));
}

/** The workspace's Telnet policy (T9.7 Decision 2): off until a workspace admin turns it on. */
export type TelnetMode = 'off' | 'on';

const isTelnetPolicy = (d: unknown): d is { mode: TelnetMode } => isObj(d) && (d.mode === 'off' || d.mode === 'on');

export async function getTelnetPolicy(api: Api, ws: string): Promise<ApiResult<TelnetMode>> {
  return mapped(await api.send('GET', `${base(ws)}/telnet-policy`, undefined, isTelnetPolicy), (d) => d.mode);
}

/** Sets the Telnet policy (workspace admins; audited by the server). */
export async function setTelnetPolicy(api: Api, ws: string, mode: TelnetMode): Promise<ApiResult<TelnetMode>> {
  return mapped(await api.send('PUT', `${base(ws)}/telnet-policy`, { mode }, isTelnetPolicy), (d) => d.mode);
}

/** A host's Telnet target (T9.7 Decision 1): an address and port, never a credential. */
export interface TelnetTarget {
  id: string;
  hostId: string;
  address: string;
  port: number;
}

/** Telnet targets a host holds at most. */
export const maxTelnetTargets = 4;
export const defaultTelnetPort = 23;

function telnetTargetOf(v: unknown): TelnetTarget | null {
  if (!isObj(v) || !isStr(v.id) || !isStr(v.hostId) || !isStr(v.address)) return null;
  if (typeof v.port !== 'number' || !Number.isInteger(v.port) || v.port < 1 || v.port > 65535) return null;
  return { id: v.id, hostId: v.hostId, address: v.address, port: v.port };
}

const telnetPath = (ws: string, host: string) => `${base(ws)}/hosts/${enc(host)}/telnet`;

/** A host's Telnet targets; view only. */
export async function listTelnetTargets(api: Api, ws: string, host: string): Promise<ApiResult<TelnetTarget[]>> {
  const ok = (d: unknown): d is unknown[] => Array.isArray(d) && d.length <= 64 && d.every((v) => telnetTargetOf(v) !== null);
  return mapped(await api.send('GET', telnetPath(ws, host), undefined, ok), (d) => d.map((v) => telnetTargetOf(v)!));
}

/** Adds a Telnet target (workspace admins, policy on); port null is 23. */
export async function createTelnetTarget(api: Api, ws: string, host: string, input: { address: string; port: number | null }) {
  const body = input.port === null ? { address: input.address } : { address: input.address, port: input.port };
  return mapped(await api.send('POST', telnetPath(ws, host), body, single(telnetTargetOf)), (d) => telnetTargetOf(d)!);
}

/** Changes a Telnet target's address and port (workspace admins, policy on). */
export async function updateTelnetTarget(api: Api, ws: string, host: string, id: string, input: { address: string; port: number }) {
  const res = await api.send('PATCH', `${telnetPath(ws, host)}/${enc(id)}`, input, single(telnetTargetOf));
  return mapped(res, (d) => telnetTargetOf(d)!);
}

/** Deletes a Telnet target (workspace admins; also while the policy is off). */
export function deleteTelnetTarget(api: Api, ws: string, host: string, id: string) {
  return api.send<undefined>('DELETE', `${telnetPath(ws, host)}/${enc(id)}`);
}

/** The WebSocket path of a Telnet target's terminal (T9.7 Decision 6); connect only. */
export const telnetTerminalPath = (ws: string, host: string, target: string) =>
  `${telnetPath(ws, host)}/${enc(target)}/terminal`;

/** address:port, with an IPv6 address in brackets. */
export const telnetAddr = (t: { address: string; port: number }) => (t.address.includes(':') ? `[${t.address}]:${t.port}` : `${t.address}:${t.port}`);

/** What installing a key on an SSH endpoint would do (R0.14). profile is the saved login used to do it. */
export interface KeyPlan {
  username: string;
  /** The host sets its own SSH user, so a key credential of any user name fits. */
  anyUser: boolean;
  profile: { id: string; name: string; secretType: 'password' | 'private_key' };
  host: string;
  address: string;
  port: number;
  jumps: number;
  prod: boolean;
}

export interface KeyInstalled {
  /** restricted: the key is there with options such as from=; it was not changed. */
  state: 'added' | 'present' | 'restricted';
  fingerprint: string;
  test: LoginTest;
}

const keyInstallPath = (ws: string, host: string, endpoint: string) =>
  `${base(ws)}/hosts/${enc(host)}/endpoints/${enc(endpoint)}/key-install`;

const isTest = (d: unknown): d is LoginTest =>
  isObj(d) && (d.result === 'accepted' || d.result === 'refused' || d.result === 'unclear') && isStr(d.message);

export function keyPlan(api: Api, ws: string, host: string, endpoint: string): Promise<ApiResult<KeyPlan>> {
  const ok = (d: unknown): d is KeyPlan =>
    isObj(d) &&
    isStr(d.username) &&
    typeof d.anyUser === 'boolean' &&
    isObj(d.profile) &&
    isStr(d.profile.id) &&
    isStr(d.profile.name) &&
    (d.profile.secretType === 'password' || d.profile.secretType === 'private_key') &&
    isStr(d.host) &&
    isStr(d.address) &&
    typeof d.port === 'number' &&
    typeof d.jumps === 'number' &&
    typeof d.prod === 'boolean';
  return api.send('GET', keyInstallPath(ws, host, endpoint), undefined, ok);
}

/** Untimed: a chain of jump hosts, the change and the test can take minutes, and the server bounds each. */
export function installKey(
  api: Api,
  ws: string,
  host: string,
  endpoint: string,
  input: { profileId: string; username: string; confirm?: 'prod' },
): Promise<ApiResult<KeyInstalled>> {
  const ok = (d: unknown): d is KeyInstalled =>
    isObj(d) && (d.state === 'added' || d.state === 'present' || d.state === 'restricted') && isStr(d.fingerprint) && isTest(d.test);
  return api.sendUntimed(keyInstallPath(ws, host, endpoint), input, ok);
}
