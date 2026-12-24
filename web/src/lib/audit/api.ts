// Typed calls for the audit log (R0.14). The server decides who may read what:
// the whole instance's log under /api/admin, one workspace's under
// /api/workspaces/{id}. Every text in an event is hostile until escaped.
import { errorText, type Api, type ApiError, type ApiResult } from '../api';
import { teamId } from '../team/team';
import { enc } from '../workspace/api';

export type AuditView = { kind: 'instance' } | { kind: 'workspace'; id: string };

/** The filter as the server takes it; '' leaves a field out. Times are RFC 3339. */
export interface AuditFilter {
  from: string;
  to: string;
  user: string;
  action: string;
  host: string;
  workspace: string;
  result: string;
}

export const emptyFilter: AuditFilter = { from: '', to: '', user: '', action: '', host: '', workspace: '', result: '' };

export interface Ref {
  id: string;
  /** '' for a user, workspace or host that is gone. */
  name: string;
}

export interface AuditEvent {
  seq: number;
  time: string;
  user: Ref | null;
  workspace: Ref | null;
  host: Ref | null;
  target: string;
  action: string;
  result: string;
  details: unknown;
  /** False for an event that does not match its own hash. */
  intact: boolean;
}

export interface Page {
  events: AuditEvent[];
  /** The `before` of the next older page; 0 at the end. */
  next: number;
}

export interface Verdict {
  ok: boolean;
  events: number;
  head: string;
  brokenAt: number;
  reason: string;
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (v: unknown) => (typeof v === 'string' ? v : '');

const refOf = (v: unknown): Ref | null => (isObj(v) && typeof v.id === 'string' ? { id: v.id, name: str(v.name) } : null);

function isPage(v: unknown): v is { events: Obj[]; next: number } {
  return (
    isObj(v) &&
    typeof v.next === 'number' &&
    Array.isArray(v.events) &&
    v.events.every((e) => isObj(e) && typeof e.seq === 'number' && typeof e.action === 'string' && typeof e.time === 'string')
  );
}

const toEvent = (e: Obj): AuditEvent => ({
  seq: e.seq as number,
  time: str(e.time),
  user: refOf(e.user),
  workspace: refOf(e.workspace),
  host: refOf(e.host),
  target: str(e.target),
  action: str(e.action),
  result: str(e.result),
  details: e.details,
  intact: e.intact !== false,
});

const base = (view: AuditView) => (view.kind === 'instance' ? '/api/admin/audit' : `/api/workspaces/${enc(view.id)}/audit`);

function query(filter: AuditFilter): URLSearchParams {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(filter)) if (v !== '') q.set(k, v);
  return q;
}

export async function listEvents(api: Api, view: AuditView, filter: AuditFilter, before = 0): Promise<ApiResult<Page>> {
  const q = query(filter);
  if (before > 0) q.set('before', String(before));
  const s = q.toString();
  const res = await api.send('GET', s ? `${base(view)}?${s}` : base(view), undefined, isPage);
  if (!res.ok) return res;
  return { ...res, data: { events: res.data.events.map(toEvent), next: res.data.next } };
}

/** The download of every event the filter matches; the server audits it. */
export function exportPath(view: AuditView, filter: AuditFilter, format: 'csv' | 'json'): string {
  const q = query(filter);
  q.set('format', format);
  return `${base(view)}/export?${q}`;
}

const isVerdict = (v: unknown): v is Obj => isObj(v) && typeof v.ok === 'boolean' && typeof v.events === 'number';

/** Checks the whole hash chain (instance admins). */
export async function verifyLog(api: Api): Promise<ApiResult<Verdict>> {
  const res = await api.send('POST', '/api/admin/audit/verify', undefined, isVerdict);
  if (!res.ok) return res;
  const d = res.data as Obj;
  return {
    ...res,
    data: {
      ok: d.ok as boolean,
      events: d.events as number,
      head: str(d.head),
      brokenAt: typeof d.brokenAt === 'number' ? d.brokenAt : 0,
      reason: str(d.reason),
    },
  };
}

/** A refusal in words; a team server without the route says it is too old. */
export function refusal(res: ApiError, what: string, team = teamId): string {
  if (team && res.status === 404) return `This server is too old to show ${what}. Update the server first.`;
  return errorText(res);
}

/** An absolute time as the audit log shows it: 2026-11-30 14:02:11 UTC. */
export function utc(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : `${d.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}
