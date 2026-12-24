// Downloads. A browser follows a link; the desktop's WebView on macOS and
// Linux can neither do that nor pick a file, so Go opens the system's Save
// panel, asks the same route itself and writes the file (T10.4). The page
// sends the route and a name to suggest, and learns the chosen file's name,
// never its folder.
import { clean } from '../redfish/api';
import { apiHref } from '../team/team';
import { errorText, type Api, type ApiResult } from '../api';
import type { Shell } from '../shell';
import { saveFilePicker, type SaveFilePicker } from '../importexport/api';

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

/**
 * Saves text the page made itself (a recovery key, R0.15): into the file
 * chosen with a picker, or else as a browser download. A window that saves
 * through Go cannot do either; savesInGo says so. '' after a cancel.
 */
export async function saveContent(name: string, content: string, picker: SaveFilePicker | null): Promise<{ text: string; failed: boolean }> {
  const blob = new Blob([content], { type: 'text/plain' });
  if (!picker) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
    return { text: 'The download has started.', failed: false };
  }
  try {
    const handle = await picker({ suggestedName: name, types: [] });
    const sink = await handle.createWritable();
    const writer = sink.getWriter();
    await writer.write(new TextEncoder().encode(content));
    await writer.close();
    return { text: `Saved as ${clean(handle.name, 128)}.`, failed: false };
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') return { text: '', failed: false };
    return { text: 'The file could not be written. Choose another place.', failed: true };
  }
}

/**
 * Saves a download the page reads itself, so that a refusal (too many events,
 * another export running) is a message and not a failed or wrong file. With a
 * picker the answer is streamed into the chosen file; without one it is
 * handed to the browser as a Blob. '' after a cancel.
 */
export async function saveRead(api: Api, from: string, name: string, picker: SaveFilePicker | null): Promise<{ text: string; failed: boolean }> {
  if (!picker) {
    const res = await api.getFile(from);
    if (!res.ok) return { text: errorText(res), failed: true };
    const url = URL.createObjectURL(res.data.blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = res.data.filename || name;
    a.click();
    // The browser reads the Blob after the click.
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
    return { text: 'The download has started.', failed: false };
  }
  let handle: Awaited<ReturnType<SaveFilePicker>>;
  let sink: WritableStream<Uint8Array>;
  try {
    handle = await picker({ suggestedName: name, types: [] });
    sink = await handle.createWritable();
  } catch (e) {
    if (e instanceof DOMException && e.name === 'AbortError') return { text: '', failed: false };
    return { text: 'The file could not be written. Choose another place.', failed: true };
  }
  const res = await api.downloadExport(from, sink);
  if (res.ok) return { text: `Saved as ${clean(handle.name, 128)}.`, failed: false };
  return { text: `${errorText(res)} Nothing was saved to ${clean(handle.name, 128)}.`, failed: true };
}
