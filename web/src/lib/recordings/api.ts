// Typed calls for terminal recordings (T8.D3): the workspace's policy, the
// list, and a recording's .cast text, which the player parses itself.
import type { Api, ApiResult } from '../api';
import { enc } from '../workspace/api';
import { maxCastBytes } from './cast';

export const modes = ['off', 'prod', 'all'] as const;
export type Mode = (typeof modes)[number];

export const modeText: Record<Mode, string> = {
  off: 'Off: terminals are not recorded.',
  prod: 'Prod hosts: terminals on hosts whose environment is prod are recorded.',
  all: 'All hosts: every terminal in this workspace is recorded.',
};

export interface Policy {
  mode: Mode;
  retentionDays: number;
}

export const statuses = ['recording', 'complete', 'failed', 'incomplete'] as const;
export type Status = (typeof statuses)[number];

export interface Recording {
  id: string;
  userId: string;
  username: string;
  hostId: string;
  hostName: string;
  environment: string;
  connection: string;
  startedAt: string;
  endedAt: string | null;
  status: Status;
  endReason: string;
  sizeBytes: number;
}

const str = (v: unknown, max = 255) => (typeof v === 'string' ? v.slice(0, max) : '');

function isPolicy(v: unknown): v is Policy {
  if (!v || typeof v !== 'object') return false;
  const p = v as Record<string, unknown>;
  return modes.includes(p.mode as Mode) && Number.isInteger(p.retentionDays);
}

/** Keeps only the fields the page shows, as text from fixed lists or cut. */
function toRecording(v: unknown): Recording | null {
  if (!v || typeof v !== 'object') return null;
  const r = v as Record<string, unknown>;
  if (typeof r.id !== 'string' || !/^[0-9a-f-]{36}$/.test(r.id) || !statuses.includes(r.status as Status)) return null;
  return {
    id: r.id,
    userId: str(r.userId, 64),
    username: str(r.username, 64),
    hostId: str(r.hostId, 64),
    hostName: str(r.hostName),
    environment: str(r.environment, 16),
    connection: str(r.connection, 64),
    startedAt: str(r.startedAt, 40),
    endedAt: typeof r.endedAt === 'string' ? r.endedAt.slice(0, 40) : null,
    status: r.status as Status,
    endReason: str(r.endReason, 64),
    sizeBytes: typeof r.sizeBytes === 'number' && r.sizeBytes >= 0 ? r.sizeBytes : 0,
  };
}

const base = (ws: string) => `/api/workspaces/${enc(ws)}`;

export function getPolicy(api: Api, ws: string): Promise<ApiResult<Policy>> {
  return api.send('GET', `${base(ws)}/recording-policy`, undefined, isPolicy);
}

export function setPolicy(api: Api, ws: string, p: Policy): Promise<ApiResult<Policy>> {
  return api.send('PUT', `${base(ws)}/recording-policy`, p, isPolicy);
}

export async function listRecordings(api: Api, ws: string): Promise<ApiResult<Recording[]>> {
  const res = await api.send<unknown[]>('GET', `${base(ws)}/recordings`, undefined, (d): d is unknown[] => Array.isArray(d));
  if (!res.ok) return res;
  return { ...res, data: res.data.map(toRecording).filter((r): r is Recording => r !== null) };
}

export function castPath(ws: string, id: string): string {
  return `${base(ws)}/recordings/${enc(id)}/cast`;
}

/** The same-origin link that downloads a recording; the server audits it. */
export const downloadHref = (ws: string, id: string) => `${castPath(ws, id)}?download=1`;

/** The same recording as plain text, as it appeared on the screen (R0.15); audited too. */
export const textHref = (ws: string, id: string) => `${castPath(ws, id)}?download=text`;

export interface Folder {
  path: string;
  canOpen: boolean;
}

const isFolder = (v: unknown): v is Folder =>
  !!v && typeof v === 'object' && 'path' in v && typeof v.path === 'string' && 'canOpen' in v && typeof v.canOpen === 'boolean';

/** Where the recordings are stored; for instance admins only. */
export const recordingFolder = (api: Api) => api.send('GET', '/api/recordings/folder', undefined, isFolder);

/** Desktop: opens that folder; the request names none. */
export const openRecordingFolder = (api: Api) => api.send<undefined>('POST', '/api/desktop/recordings/open', {});

export function fetchCast(api: Api, ws: string, id: string): Promise<ApiResult<string>> {
  return api.getText(castPath(ws, id), maxCastBytes);
}
