// Typed calls for the Workspaces section of the admin page. Only instance
// admins reach these routes; the server decides every call.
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

/** Makes username, the signed-in instance admin, an admin of the workspace; audited like any membership. */
export const joinAsAdmin = (api: Api, workspace: string, username: string) =>
  api.send('PUT', `/api/admin/workspaces/${enc(workspace)}/members/${enc(username)}`, { role: 'admin' });
