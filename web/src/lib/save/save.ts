// Downloads. A browser follows a link; the desktop's WebView on macOS and
// Linux can neither do that nor pick a file, so Go opens the system's Save
// panel, asks the same route itself and writes the file (T10.4). The page
// sends the route and a name to suggest, and learns the chosen file's name,
// never its folder.
import { clean } from '../redfish/api';
import { apiHref } from '../team/team';
import { errorText, type Api, type ApiResult } from '../api';
import type { Shell } from '../shell';
import { saveFilePicker } from '../importexport/api';

/** Whether this window saves through Go: a WebView without a picker of its own. */
export const savesInGo = (shell: Shell | undefined): boolean => (!!shell?.desktop?.() || !!shell?.webview?.()) && !saveFilePicker();

const isSaved = (v: unknown): v is { saved: boolean; name?: string } =>
  typeof v === 'object' && v !== null && 'saved' in v && typeof v.saved === 'boolean' && (!('name' in v) || typeof v.name === 'string');

/** Saves the answer of a download route. from is its path in this API. */
export async function saveInGo(api: Api, from: string, name: string): Promise<ApiResult<{ saved: boolean; name: string }>> {
  const res = await api.sendUntimed('/api/desktop/save', { from: apiHref(from), name }, isSaved);
  if (!res.ok) return res;
  // The name is shown, so it is cleaned and cut like every other file-derived string.
  return { ok: true, status: res.status, data: { saved: res.data.saved, name: clean(res.data.name ?? '', 128) } };
}

/** saveInGo as one line for the user; '' after a cancel. */
export async function saveText(api: Api, from: string, name: string): Promise<{ text: string; failed: boolean }> {
  const res = await saveInGo(api, from, name);
  if (!res.ok) return { text: errorText(res), failed: true };
  return { text: res.data.saved ? `Saved as ${res.data.name || 'the file'}.` : '', failed: false };
}
