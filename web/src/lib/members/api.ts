// Typed calls for a workspace's members (T2.1c routes, T9.3c screen). The
// server decides every change and audits it as membership.set or
// membership.remove; members are named by username in the path.
import type { Api, ApiResult } from '../api';
import { clean } from '../redfish/api';
import { enc, type Folder, type Role } from '../workspace/api';

/** A folder-scoped member's base role: "none" sees only granted folders, "viewer" sees all read-only. */
export type MemberRole = Role | 'none';
export type GrantRole = 'viewer' | 'operator';

export interface Grant {
  folderId: string;
  role: GrantRole;
  /** Run commands on many hosts in this folder; operator grants only. */
  fleet: boolean;
}

export interface Member {
  userId: string;
  username: string;
  /** What was given by hand; empty for a member only through groups. */
  role: MemberRole | '';
  /** The run_fleet grant; only a workspace-wide operator ever holds it (T9.3a). */
  fleet: boolean;
  /** "folders" for a folder-scoped member; absent for a workspace-wide one (T10.1c). */
  scope?: 'folders';
  grants: Grant[];
  /** The single sign-on provider the account is linked to or was provisioned from; absent for a local account (T10.3 review M3). */
  provider?: string;
  /** Rights through groups, in addition to what was given by hand. */
  groups: GroupRight[];
}

export interface GroupRight {
  group: string;
  /** Empty for the whole workspace. */
  folderId: string;
  role: Role;
  fleet: boolean;
}

const roles: readonly Role[] = ['admin', 'operator', 'viewer'];
const scopedRoles: readonly MemberRole[] = ['none', 'viewer'];
const grantRoles: readonly GrantRole[] = ['viewer', 'operator'];
type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string';

/** Usernames are at most 64 characters on the server; a longer one is malformed. */
export const maxUsername = 64;

function grantOf(v: unknown): Grant | null {
  if (!isObj(v) || !isStr(v.folderId) || v.folderId === '' || !grantRoles.includes(v.role as GrantRole)) return null;
  return { folderId: v.folderId, role: v.role as GrantRole, fleet: v.fleet === true && v.role === 'operator' };
}

function groupOf(v: unknown): GroupRight | null {
  if (!isObj(v) || !isStr(v.group) || !roles.includes(v.role as Role)) return null;
  return { group: clean(v.group, 255), folderId: isStr(v.folderId) ? v.folderId : '', role: v.role as Role, fleet: v.fleet === true };
}

function memberOf(v: unknown, grants: unknown): Member | null {
  if (!isObj(v) || !isStr(v.userId) || !isStr(v.username)) return null;
  const scoped = v.scope === 'folders';
  if (v.scope !== undefined && !scoped) return null;
  const groups = Array.isArray(v.groups) ? v.groups.map(groupOf) : [];
  if (!groups.every((g) => g !== null)) return null;
  const onlyGroups = !scoped && v.role === '' && groups.length > 0;
  if (!onlyGroups && !(scoped ? scopedRoles : (roles as readonly MemberRole[])).includes(v.role as MemberRole)) return null;
  const username = clean(v.username, maxUsername);
  if (username === '' || username !== v.username || v.userId === '') return null;
  const list = scoped && Array.isArray(grants) ? grants.map(grantOf) : [];
  if (!list.every((g) => g !== null)) return null;
  const m: Member = {
    userId: v.userId,
    username,
    role: v.role as Member['role'],
    groups: groups as GroupRight[],
    fleet: !scoped && v.fleet === true && v.role === 'operator',
    grants: list as Grant[],
  };
  if (scoped) m.scope = 'folders';
  if (isStr(v.provider) && v.provider !== '') m.provider = clean(v.provider, maxUsername);
  return m;
}

function membersOf(d: unknown): Member[] | null {
  if (!isObj(d) || !Array.isArray(d.members)) return null;
  const byUser = isObj(d.grants) ? d.grants : {};
  const out = d.members.map((m) => memberOf(m, isObj(m) && isStr(m.userId) ? byUser[m.userId] : undefined));
  if (!out.every((m) => m !== null)) return null;
  // Usernames key the table.
  return new Set(out.map((m) => m!.username)).size === out.length ? (out as Member[]) : null;
}

export interface FolderPath {
  id: string;
  path: string;
}

/** Folder paths such as "DC1 / Rack 4", sorted, so same-named folders can be told apart. */
export function folderPaths(list: Folder[]): FolderPath[] {
  const byId = new Map(list.map((f) => [f.id, f]));
  const pathOf = (f: Folder): string => {
    const names: string[] = [];
    const seen = new Set<string>();
    for (let at: Folder | undefined = f; at && !seen.has(at.id); at = at.parentId ? byId.get(at.parentId) : undefined) {
      seen.add(at.id);
      names.unshift(clean(at.name, 128));
    }
    return names.join(' / ');
  };
  return list.map((f) => ({ id: f.id, path: pathOf(f) })).sort((a, b) => a.path.localeCompare(b.path));
}

const base = (ws: string) => `/api/workspaces/${enc(ws)}/members`;

export async function listMembers(api: Api, ws: string): Promise<ApiResult<Member[]>> {
  const res = await api.send('GET', base(ws), undefined, (d): d is unknown => membersOf(d) !== null);
  return res.ok ? { ...res, data: membersOf(res.data)! } : res;
}

/**
 * Adds a member or changes their role. fleet is sent as the checkbox's
 * state; it is left out for an admin or viewer, so the server keeps its
 * rule (any role but operator clears the grant).
 */
export function setMember(api: Api, ws: string, username: string, role: MemberRole, fleet?: boolean, scope?: 'folders' | 'workspace') {
  const body: { role: MemberRole; fleet?: boolean; scope?: string } = { role };
  if (scope !== undefined) body.scope = scope;
  // A folder-scoped member never holds fleet (the server answers 400).
  if (role === 'operator' && scope !== 'folders' && fleet !== undefined) body.fleet = fleet;
  return api.send<undefined>('PUT', `${base(ws)}/${enc(username)}`, body);
}

const grantPath = (ws: string, username: string, folderId: string) => `${base(ws)}/${enc(username)}/grants/${enc(folderId)}`;

/** Adds or changes a folder grant; fleet is true only for an operator grant. */
export function setGrant(api: Api, ws: string, username: string, folderId: string, role: GrantRole, fleet: boolean) {
  return api.send<undefined>('PUT', grantPath(ws, username, folderId), { role, fleet: role === 'operator' && fleet });
}

export function removeGrant(api: Api, ws: string, username: string, folderId: string) {
  return api.send<undefined>('DELETE', grantPath(ws, username, folderId));
}

export function removeMember(api: Api, ws: string, username: string) {
  return api.send<undefined>('DELETE', `${base(ws)}/${enc(username)}`);
}
