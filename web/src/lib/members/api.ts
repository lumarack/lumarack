// Typed calls for a workspace's members (T2.1c routes, T9.3c screen). The
// server decides every change and audits it as membership.set or
// membership.remove; members are named by username in the path.
import type { Api, ApiResult } from '../api';
import { clean } from '../redfish/api';
import { enc, type Role } from '../workspace/api';

export interface Member {
  userId: string;
  username: string;
  role: Role;
  /** The run_fleet grant; only an operator ever holds it (T9.3a). */
  fleet: boolean;
}

const roles: readonly Role[] = ['admin', 'operator', 'viewer'];
type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const isStr = (v: unknown): v is string => typeof v === 'string';

/** Usernames are at most 64 characters on the server; a longer one is malformed. */
export const maxUsername = 64;

function memberOf(v: unknown): Member | null {
  if (!isObj(v) || !isStr(v.userId) || !isStr(v.username) || !roles.includes(v.role as Role)) return null;
  const username = clean(v.username, maxUsername);
  if (username === '' || username !== v.username || v.userId === '') return null;
  return { userId: v.userId, username, role: v.role as Role, fleet: v.fleet === true && v.role === 'operator' };
}

function membersOf(d: unknown): Member[] | null {
  if (!isObj(d) || !Array.isArray(d.members)) return null;
  const out = d.members.map(memberOf);
  if (!out.every((m) => m !== null)) return null;
  // Usernames key the table.
  return new Set(out.map((m) => m!.username)).size === out.length ? (out as Member[]) : null;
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
export function setMember(api: Api, ws: string, username: string, role: Role, fleet?: boolean) {
  const body: { role: Role; fleet?: boolean } = { role };
  if (role === 'operator' && fleet !== undefined) body.fleet = fleet;
  return api.send<undefined>('PUT', `${base(ws)}/${enc(username)}`, body);
}

export function removeMember(api: Api, ws: string, username: string) {
  return api.send<undefined>('DELETE', `${base(ws)}/${enc(username)}`);
}
