// Typed calls for the Workspaces section of the admin page. Only instance
// admins reach these routes (the desktop's one user is one, without the
// membership routes); the server decides every call.
import type { Api, ApiResult } from '../api';
import { enc } from '../workspace/api';

export interface AdminWorkspace {
  id: string;
  name: string;
}

const isWorkspace = (v: unknown): v is AdminWorkspace =>
  !!v && typeof v === 'object' && 'id' in v && typeof v.id === 'string' && v.id !== '' && 'name' in v && typeof v.name === 'string';

const isList = (data: unknown): data is { workspaces: AdminWorkspace[] } =>
  !!data && typeof data === 'object' && 'workspaces' in data && Array.isArray(data.workspaces) && data.workspaces.every(isWorkspace);

/** Every workspace, also those the caller is not a member of. */
export async function listAllWorkspaces(api: Api): Promise<ApiResult<AdminWorkspace[]>> {
  const res = await api.send('GET', '/api/admin/workspaces', undefined, isList);
  return res.ok ? { ...res, data: res.data.workspaces } : res;
}

export const createWorkspace = (api: Api, name: string) => api.send('POST', '/api/admin/workspaces', { name }, isWorkspace);

export const renameWorkspace = (api: Api, workspace: string, name: string) =>
  api.send('PATCH', `/api/admin/workspaces/${enc(workspace)}`, { name }, isWorkspace);

/** Deletes a workspace that still has the name and holds no more than the list the admin confirmed. */
export const deleteWorkspace = (api: Api, workspace: string, name: string, lost: WorkspaceItem[]) =>
  api.send<undefined>('DELETE', `/api/admin/workspaces/${enc(workspace)}`, { name, lost });

/** One kind of thing a workspace holds, with how many (internal/core/org/contents.go). */
export interface WorkspaceItem {
  kind: string;
  count: number;
}

/** What stands in the way of deleting a workspace, and what would go with it. */
export interface WorkspaceContents {
  blocking: WorkspaceItem[];
  lost: WorkspaceItem[];
}

const isItem = (v: unknown): v is WorkspaceItem =>
  !!v && typeof v === 'object' && 'kind' in v && typeof v.kind === 'string' && 'count' in v && typeof v.count === 'number';

const isContents = (v: unknown): v is WorkspaceContents =>
  !!v &&
  typeof v === 'object' &&
  'blocking' in v &&
  Array.isArray(v.blocking) &&
  v.blocking.every(isItem) &&
  'lost' in v &&
  Array.isArray(v.lost) &&
  v.lost.every(isItem);

export const workspaceContents = (api: Api, workspace: string) =>
  api.send('GET', `/api/admin/workspaces/${enc(workspace)}/contents`, undefined, isContents);

/** A count of a kind in words; a kind this page does not know keeps its own name. */
export function describeItem({ kind, count }: WorkspaceItem): string {
  const words: Record<string, [string, string]> = {
    folders: ['folder', 'folders'],
    hosts: ['host', 'hosts'],
    credentials: ['credential profile', 'credential profiles'],
    tags: ['tag', 'tags'],
    smart_folders: ['smart folder', 'smart folders'],
    discovery_runs: ['discovery run', 'discovery runs'],
    discovery_ranges: ['discovery range', 'discovery ranges'],
    recordings: ['terminal recording (kept until its retention ends)', 'terminal recordings (kept until their retention ends)'],
    runs: ['command run (kept until its retention ends)', 'command runs (kept until their retention ends)'],
    members: ['member (loses access)', 'members (lose access)'],
    group_mappings: ['group mapping', 'group mappings'],
    runbooks: ['runbook', 'runbooks'],
    macros: ['macro', 'macros'],
    schedules: ['discovery schedule', 'discovery schedules'],
    run_schedules: ['schedule for commands', 'schedules for commands'],
    channels: ['alert channel', 'alert channels'],
    media_links: ['media link', 'media links'],
    preferences: ['saved layout or other preference', 'saved layouts and other preferences'],
  };
  const [one, many] = words[kind] ?? [kind, kind];
  return `${count} ${count === 1 ? one : many}`;
}

/** Makes username, the signed-in instance admin, an admin of the workspace; audited like any membership. */
export const joinAsAdmin = (api: Api, workspace: string, username: string) =>
  api.send('PUT', `/api/admin/workspaces/${enc(workspace)}/members/${enc(username)}`, { role: 'admin' });
