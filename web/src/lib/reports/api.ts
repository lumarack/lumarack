// The fixed reports of a workspace (R0.14): names and times only. Which role
// may ask for which mirrors internal/api/reports.go; the server decides.
import type { Api, ApiResult } from '../api';
import { enc, type Workspace } from '../workspace/api';

export type ReportName = 'connections' | 'hosts-without-login' | 'old-credentials' | 'quiet-hosts';

export interface ReportInfo {
  name: ReportName;
  label: string;
  about: string;
  params: 'range' | 'days' | 'none';
  adminOnly: boolean;
}

export const reportList: readonly ReportInfo[] = [
  {
    name: 'connections',
    label: 'Connections',
    about: 'Who connected to which host, and when.',
    params: 'range',
    adminOnly: true,
  },
  {
    name: 'hosts-without-login',
    label: 'Hosts without a saved login',
    about: 'Hosts with an SSH, BMC or other endpoint for which no login is saved.',
    params: 'none',
    adminOnly: false,
  },
  {
    name: 'old-credentials',
    label: 'Old credentials',
    about: 'Credentials whose password or key was not changed for a while, and the hosts that use them.',
    params: 'days',
    adminOnly: true,
  },
  {
    name: 'quiet-hosts',
    label: 'Hosts nobody connects to',
    about: 'Hosts that nobody connected to for a while.',
    params: 'days',
    adminOnly: true,
  },
];

/** The reports the user's role in ws allows. */
export const reportsFor = (ws: Workspace): ReportInfo[] =>
  reportList.filter((r) => !r.adminOnly || (ws.role === 'admin' && !ws.limited));

export interface Ref {
  id: string;
  name: string;
}

export interface Connection {
  time: string;
  user: Ref;
  host: Ref;
  kind: string;
  address: string;
}

export interface LoginGap {
  id: string;
  name: string;
  environment: string;
  missing: string[];
}

export interface OldCredential {
  id: string;
  name: string;
  kind: string;
  secretType: string;
  username: string;
  changedAt: string | null;
  hosts: { id: string; name: string; inherited: boolean }[];
  hostTotal: number;
}

export interface QuietHost {
  id: string;
  name: string;
  last: string | null;
}

export type ReportData = { more: boolean } & (
  | { name: 'connections'; rows: Connection[] }
  | { name: 'hosts-without-login'; rows: LoginGap[] }
  | { name: 'old-credentials'; rows: OldCredential[] }
  | { name: 'quiet-hosts'; rows: QuietHost[] }
);

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown) => (typeof v === 'string' ? v : '');
const time = (v: unknown) => (typeof v === 'string' ? v : null);
const list = (v: unknown): Obj[] => (Array.isArray(v) ? v.filter(isObj) : []);
const ref = (v: unknown): Ref => (isObj(v) ? { id: str(v.id), name: str(v.name) } : { id: '', name: '' });

const readers = {
  connections: (r: Obj): Connection => ({ time: str(r.time), user: ref(r.user), host: ref(r.host), kind: str(r.kind), address: str(r.address) }),
  'hosts-without-login': (r: Obj): LoginGap => ({
    id: str(r.id),
    name: str(r.name),
    environment: str(r.environment),
    missing: Array.isArray(r.missing) ? r.missing.map(str) : [],
  }),
  'old-credentials': (r: Obj): OldCredential => ({
    id: str(r.id),
    name: str(r.name),
    kind: str(r.kind),
    secretType: str(r.secretType),
    username: str(r.username),
    changedAt: time(r.changedAt),
    hosts: list(r.hosts).map((h) => ({ id: str(h.id), name: str(h.name), inherited: h.inherited === true })),
    hostTotal: typeof r.hostTotal === 'number' ? r.hostTotal : 0,
  }),
  'quiet-hosts': (r: Obj): QuietHost => ({ id: str(r.id), name: str(r.name), last: time(r.last) }),
};

const isReport = (v: unknown): v is { rows: Obj[]; more: boolean } =>
  isObj(v) && typeof v.more === 'boolean' && Array.isArray(v.rows) && v.rows.every(isObj);

const path = (ws: string, name: ReportName, suffix: string, q: URLSearchParams) => {
  const s = q.toString();
  return `/api/workspaces/${enc(ws)}/reports/${name}${suffix}${s ? `?${s}` : ''}`;
};

export const csvPath = (ws: string, name: ReportName, q: URLSearchParams) => path(ws, name, '/csv', q);

export async function getReport(api: Api, ws: string, name: ReportName, q: URLSearchParams): Promise<ApiResult<ReportData>> {
  const res = await api.send('GET', path(ws, name, '', q), undefined, isReport);
  if (!res.ok) return res;
  return { ...res, data: { name, more: res.data.more, rows: res.data.rows.map(readers[name] as (r: Obj) => unknown) } as ReportData };
}
