// Finding hosts (R0.18): one search for the pickers, the tree's finder and the
// command palette. The server matches the words with a host's name, addresses,
// tags and folders, and answers only what the user may list (T215).
import type { Api, ApiResult } from '../api';
import { clean } from '../redfish/api';
import type { Environment } from '../types';
import { filterHosts, type Folder, type Host, type HostPage } from '../workspace/api';

/** The longest query sent or matched, in characters and in UTF-8 bytes, as the server bounds a name. */
export const maxQuery = 64;
export const maxQueryBytes = 128;
/** More words than anybody types; the server takes 32 conditions. */
const maxWords = 10;
/** Quiet time after a keystroke before a search is sent. */
export const debounceMs = 200;

/**
 * The query as it is searched: trimmed and cut, or '' when it holds characters
 * no name has (control, format or separator characters), which the server
 * would refuse.
 */
export function cleanQuery(text: string): string {
  const enc = new TextEncoder();
  let cut = '';
  for (const ch of [...text.trim()].slice(0, maxQuery)) {
    if (enc.encode(cut + ch).length > maxQueryBytes) break;
    cut += ch;
  }
  const q = cut.trim();
  return /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(q) ? '' : q;
}

/** A page of the hosts that match every word of text, or of all hosts for ''. */
export function findHosts(api: Api, workspace: string, text: string, cursor: string | null, limit: number): Promise<ApiResult<HostPage>> {
  const words = cleanQuery(text).split(/\s+/).filter(Boolean).slice(0, maxWords);
  const all = words.map((value) => ({ field: 'text', op: 'contains', value }));
  return filterHosts(api, workspace, all.length ? { all } : null, cursor, limit);
}

/** A host as a picker shows and keeps it. */
export interface PickedHost {
  id: string;
  /** '' while only the ID is known. */
  name: string;
  environment: Environment | null;
}

export const pickedOf = (h: Host): PickedHost => ({ id: h.id, name: clean(h.name, 128), environment: h.environment });

/** Every folder's path, such as "DC1 / Rack 4", by its ID. */
export function folderPaths(list: Folder[]): Map<string, string> {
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
  return new Map(list.map((f) => [f.id, pathOf(f)]));
}

/** The address to show beside a host: the one that was searched for, else its SSH one, else its first. */
export function addressOf(h: Host, text: string): string {
  const eps = h.endpoints ?? [];
  const words = cleanQuery(text).toLocaleLowerCase().split(/\s+/).filter(Boolean);
  const hit = eps.find((e) => words.some((w) => e.address.toLocaleLowerCase().includes(w)));
  const e = hit ?? eps.find((x) => x.kind === 'ssh') ?? eps[0];
  return e ? clean(e.address, 253) : '';
}
