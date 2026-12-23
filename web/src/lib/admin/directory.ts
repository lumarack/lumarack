// Typed calls for the LDAP directory and the roles of groups (R0.13), for
// instance admins. Passwords are sent once in a request body and never read
// back, stored or logged here.
import type { Api, ApiResult } from '../api';

export type Kind = 'ad' | 'ldap';
export type Tls = 'ldaps' | 'starttls';
export type Bind = 'service' | 'direct';

export interface DirectoryConfig {
  enabled: boolean;
  name: string;
  kind: Kind;
  /** host:port, tried in order. */
  servers: string[];
  tls: Tls;
  /** Certificates in PEM form, or empty for the system's. */
  ca: string;
  bind: Bind;
  bindDn: string;
  upnSuffix: string;
  baseDn: string;
  userFilter: string;
  loginAttr: string;
  groupBase: string;
  provision: boolean;
  maxFailures: number;
}

export interface DirectoryView extends DirectoryConfig {
  configured: boolean;
  /** The service account's password is stored. */
  hasSecret: boolean;
  check: { at: string; users: number; problem: string } | null;
}

export interface Step {
  name: string;
  /** The server asked, or the search base. */
  server?: string;
  /** A constant code, or empty when the step went well. */
  problem: string;
}

export interface FoundUser {
  id: string;
  login: string;
  name: string;
  dn: string;
  off: string;
}

export interface FoundGroup {
  key: string;
  name: string;
  dn: string;
}

export interface GroupMapping {
  id: string;
  provider: string;
  groupKey: string;
  groupName: string;
  workspaceId: string;
  workspace: string;
  folderId: string;
  folder: string;
  role: 'admin' | 'operator' | 'viewer' | 'instance_admin';
  fleet: boolean;
  holders: number;
  /** Made for an earlier setup of the provider: it gives nothing. */
  inactive?: boolean;
}

export interface TestResult {
  steps: Step[];
  user: FoundUser | null;
  groupCount: number;
  roles: GroupMapping[];
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const strings = (v: Obj, ...keys: string[]) => keys.every((k) => typeof v[k] === 'string');

const isView = (d: unknown): d is DirectoryView & { servers: string[] | null } =>
  isObj(d) &&
  strings(d, 'name', 'kind', 'tls', 'ca', 'bind', 'bindDn', 'upnSuffix', 'baseDn', 'userFilter', 'loginAttr', 'groupBase') &&
  typeof d.enabled === 'boolean' &&
  typeof d.configured === 'boolean' &&
  typeof d.hasSecret === 'boolean' &&
  (d.servers === null || Array.isArray(d.servers));

const isUser = (d: unknown): d is FoundUser => isObj(d) && strings(d, 'id', 'login', 'name', 'dn', 'off');
const isMapping = (d: unknown): d is GroupMapping =>
  isObj(d) && strings(d, 'id', 'provider', 'groupKey', 'groupName', 'workspaceId', 'workspace', 'folderId', 'folder', 'role') && typeof d.holders === 'number';
const isTest = (d: unknown): d is TestResult =>
  isObj(d) &&
  Array.isArray(d.steps) &&
  d.steps.every((s) => isObj(s) && strings(s, 'name', 'problem')) &&
  (d.user === null || isUser(d.user)) &&
  typeof d.groupCount === 'number' &&
  Array.isArray(d.roles) &&
  d.roles.every(isMapping);

const path = '/api/admin/directory';
const view = (res: ApiResult<DirectoryView>): ApiResult<DirectoryView> => (res.ok ? { ...res, data: { ...res.data, servers: res.data.servers ?? [] } } : res);

export const getDirectory = async (api: Api) => view(await api.send('GET', path, undefined, isView));
export const saveDirectory = async (api: Api, c: DirectoryConfig, bindPassword: string) =>
  view(await api.send('PUT', path, { ...c, bindPassword }, isView));
export const removeDirectory = (api: Api) => api.send<undefined>('DELETE', path);
export const testDirectory = (api: Api, c: DirectoryConfig, bindPassword: string, testUser: string, testPassword: string) =>
  api.send('POST', `${path}/test`, { ...c, bindPassword, testUser, testPassword }, isTest);

export async function findUser(api: Api, username: string): Promise<ApiResult<FoundUser | null>> {
  const res = await api.send('POST', `${path}/find-user`, { username }, (d): d is { user: FoundUser | null } => isObj(d) && (d.user === null || isUser(d.user)));
  return res.ok ? { ...res, data: res.data.user } : res;
}

export async function findGroups(api: Api, name: string): Promise<ApiResult<FoundGroup[]>> {
  const ok = (d: unknown): d is { groups: FoundGroup[] } =>
    isObj(d) && Array.isArray(d.groups) && d.groups.every((g) => isObj(g) && strings(g, 'key', 'name', 'dn'));
  const res = await api.send('POST', `${path}/find-groups`, { name }, ok);
  return res.ok ? { ...res, data: res.data.groups } : res;
}

export interface Mappings {
  mappings: GroupMapping[];
  /** The directory and the sign-in providers that send groups. */
  providers: { id: string; name: string }[];
}

const isMappings = (d: unknown): d is Mappings =>
  isObj(d) && Array.isArray(d.mappings) && d.mappings.every(isMapping) && Array.isArray(d.providers) && d.providers.every((p) => isObj(p) && strings(p, 'id', 'name'));

export const listMappings = (api: Api) => api.send('GET', '/api/admin/group-mappings', undefined, isMappings);
export const createMapping = (
  api: Api,
  m: Pick<GroupMapping, 'provider' | 'groupKey' | 'groupName' | 'workspaceId' | 'folderId' | 'role' | 'fleet'>,
  confirmInstanceAdmin: boolean,
) => api.send('POST', '/api/admin/group-mappings', { ...m, confirmInstanceAdmin }, isMapping);
export const deleteMapping = (api: Api, id: string) => api.send<undefined>('DELETE', `/api/admin/group-mappings/${encodeURIComponent(id)}`);

const stepNames: Record<string, string> = {
  connect: 'Connection and certificate',
  account: 'Service account',
  base: 'Search base',
  user: 'User found',
  password: 'User’s password',
  groups: 'Groups read',
};

export const stepText = (s: Step) => `${stepNames[s.name] ?? s.name}${s.server ? ` (${s.server})` : ''}`;

const problems: Record<string, string> = {
  address_denied: 'This address is not allowed.',
  name_not_found: 'The server name cannot be resolved.',
  no_connection: 'The server does not answer on this port.',
  certificate_untrusted: 'The certificate is not signed by a CA this server trusts. Paste your CA’s certificate below.',
  certificate_name: 'The certificate is for another name. Use the name in the certificate as the server address.',
  certificate_expired: 'The certificate has expired or is not valid yet.',
  tls_failed: 'No secure connection. Check the encryption and the port: LDAPS uses 636, StartTLS 389.',
  account_refused: 'The directory refused the service account. Check its name and password.',
  account_paused: 'The directory refused the service account several times. Wait 30 minutes, so that it is not locked there.',
  base_not_found: 'This search base does not exist, or the service account cannot read it.',
  search_refused: 'The directory refused the search. Check what the service account may read.',
  too_much: 'The directory’s answer is too large.',
  too_slow: 'The directory stopped the search before it was done. An index on the ID, name and member attributes helps.',
  incomplete: 'The directory left out what is needed: the stable ID, the account state or the groups. Let the service account read them.',
  bad_answer: 'The directory’s answer cannot be read.',
  sealed: 'The vault is sealed.',
  failed: 'Something went wrong on the server. Check the server log.',
  unknown_user: 'No user, or more than one, matches in the search base with the user filter.',
  name_not_supported: 'Without a service account, names can hold only Latin letters.',
  wrong_password: 'The password is wrong, or the directory wants it changed first.',
  paused: 'Too many wrong passwords for this user. Wait 30 minutes.',
  disabled: 'The user is disabled or locked in the directory.',
  expired: 'The user’s account has expired in the directory.',
};

export const problemText = (code: string) => problems[code] ?? code;
