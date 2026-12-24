// The organization tree of one workspace: folders, the hosts in each
// folder (loaded when first expanded, page by page), hosts outside any
// folder and smart folders. rows is the visible tree, flattened in order,
// with what the ARIA tree pattern needs on each row.
import { errorText, type Api, type ApiResult } from '../api';
import {
  addRecent,
  listFolders,
  listHosts,
  listShortcuts,
  setFavorite,
  listSmartFolders,
  smartFolderHosts,
  type Folder,
  type Host,
  type HostPage,
  type SmartFolder,
} from './api';

export type RowKind = 'favorites' | 'recent' | 'folder' | 'host' | 'unfiled' | 'smart-root' | 'smart' | 'more' | 'status';

export interface Row {
  key: string;
  kind: RowKind;
  label: string;
  level: number;
  posinset: number;
  setsize: number;
  parentKey: string | null;
  /** Whether the row has children it can show (folders and groups). */
  expandable: boolean;
  expanded: boolean;
  folder?: Folder;
  host?: Host;
  smart?: SmartFolder;
  /** For host, more and status rows: the list they belong to. */
  group?: string;
  /** For status rows: a failed load that Enter retries. */
  failed?: boolean;
}

interface HostList {
  hosts: Host[];
  next: string | null;
  state: 'loading' | 'ready' | 'failed';
  error: string;
}

export const favoritesKey = 'favorites';
export const recentKey = 'recent';
export const unfiledKey = 'unfiled';
export const smartRootKey = 'smart-root';
export const folderKey = (id: string) => `folder:${id}`;
export const smartKey = (id: string) => `smart:${id}`;
export const hostKey = (group: string, id: string) => `host:${group}:${id}`;

const byName = (a: string, b: string) => a.localeCompare(b, undefined, { sensitivity: 'base' });

type Draft = Omit<Row, 'posinset' | 'setsize'>;

export class TreeModel {
  folders = $state<Folder[]>([]);
  smartFolders = $state<SmartFolder[]>([]);
  lists = $state<Record<string, HostList>>({});
  expanded = $state<Record<string, boolean>>({});
  /** The user's own favourite and recently opened hosts (R0.10). */
  favorites = $state<Host[]>([]);
  recent = $state<Host[]>([]);

  #shortcutsAsk = 0;
  #api: Api;
  /** Each host list's latest first-page load, so a caller can wait for it. */
  #first = new Map<string, Promise<void>>();
  readonly workspace: string;

  rows = $derived.by(() => this.#flatten());

  /** Which shortcut sections the user wants in the tree (R0.15). */
  #shows: () => { favourites: boolean; recent: boolean };

  constructor(api: Api, workspace: string, shows: () => { favourites: boolean; recent: boolean } = () => ({ favourites: true, recent: true })) {
    this.#shows = shows;
    this.#api = api;
    this.workspace = workspace;
  }

  /** Loads folders and smart folders; answers the error text, or '' on success. */
  async load(): Promise<string> {
    const [folders, smart] = await Promise.all([
      listFolders(this.#api, this.workspace),
      listSmartFolders(this.#api, this.workspace),
    ]);
    if (!folders.ok) return errorText(folders);
    if (!smart.ok) return errorText(smart);
    this.folders = folders.data;
    this.smartFolders = smart.data;
    void this.loadShortcuts();
    return '';
  }

  /** Reads favourites and recent again; a failure keeps what is shown, they are only shortcuts. */
  async loadShortcuts(): Promise<void> {
    const ask = ++this.#shortcutsAsk;
    const res = await listShortcuts(this.#api, this.workspace);
    if (!res.ok || ask !== this.#shortcutsAsk) return;
    this.favorites = res.data.favorites;
    this.recent = res.data.recent;
  }

  /** The recent list was cleared elsewhere; a reply still on its way is dropped. */
  forgetRecent(): void {
    this.#shortcutsAsk++;
    this.recent = [];
    void this.loadShortcuts();
  }

  isFavorite(hostId: string): boolean {
    return this.favorites.some((h) => h.id === hostId);
  }

  /** Stars or unstars a host; answers the error text, or ''. */
  async setFavorite(hostId: string, on: boolean): Promise<string> {
    const res = await setFavorite(this.#api, this.workspace, hostId, on);
    if (!res.ok) return errorText(res);
    await this.loadShortcuts();
    return '';
  }

  /** The user opened a terminal, files or a BMC panel of the host. */
  async noteRecent(hostId: string): Promise<void> {
    const res = await addRecent(this.#api, this.workspace, hostId);
    if (res.ok) await this.loadShortcuts();
  }

  /** Reads the folders again, and every host list that was loaded. */
  async reload(): Promise<string> {
    const err = await this.load();
    if (err) return err;
    const known = new Set(this.folders.map((f) => folderKey(f.id)));
    for (const group of Object.keys(this.lists)) {
      if (group.startsWith('folder:') && !known.has(group)) delete this.lists[group];
      else void this.loadHosts(group);
    }
    await this.loadShortcuts();
    return '';
  }

  childFolders(parentId: string | null): Folder[] {
    return this.folders
      .filter((f) => f.parentId === parentId)
      .sort((a, b) => a.sortOrder - b.sortOrder || byName(a.name, b.name));
  }

  folder(id: string): Folder | undefined {
    return this.folders.find((f) => f.id === id);
  }

  /** The folder's names from the top level down, bounded against cycles. */
  pathOf(id: string | null): string[] {
    const names: string[] = [];
    const seen = new Set<string>();
    let cur = id ? this.folder(id) : undefined;
    while (cur && !seen.has(cur.id)) {
      seen.add(cur.id);
      names.unshift(cur.name);
      cur = cur.parentId ? this.folder(cur.parentId) : undefined;
    }
    return names;
  }

  /** Whether folder id is ancestor itself or lies below it, bounded against cycles. */
  isWithin(id: string, ancestor: string): boolean {
    const seen = new Set<string>();
    let cur: string | null = id;
    while (cur && !seen.has(cur)) {
      if (cur === ancestor) return true;
      seen.add(cur);
      cur = this.folder(cur)?.parentId ?? null;
    }
    return false;
  }

  /** The name of a host the tree has loaded. */
  hostName(id: string): string | undefined {
    for (const list of Object.values(this.lists)) {
      const h = list.hosts.find((x) => x.id === id);
      if (h) return h.name;
    }
    return undefined;
  }

  /**
   * Where a row can move to: dest is a folder ID, or null for the top level
   * (folders) or outside any folder (hosts). Its current place, the folder
   * itself and its subfolders are refused before any request; the server
   * refuses them too.
   */
  canMove(row: Row, dest: string | null): boolean {
    // A folder above a scoped member's grants is only the way down: never moved, never a destination.
    if (row.folder?.ancestorOnly) return false;
    if (dest && this.folder(dest)?.ancestorOnly) return false;
    if (row.kind === 'host' && row.host) return row.host.folderId !== dest;
    if (row.kind === 'folder' && row.folder) {
      if (row.folder.parentId === dest) return false;
      return dest === null || !this.isWithin(dest, row.folder.id);
    }
    return false;
  }

  /** The host list key of a folder or a group row. */
  static groupOf(row: Row): string | null {
    if (row.kind === 'folder' || row.kind === 'unfiled' || row.kind === 'smart') return row.key;
    return null;
  }

  setExpanded(key: string, open: boolean) {
    this.expanded[key] = open;
    // Favourites and recent are read as a whole, not as folder lists.
    if (key === favoritesKey || key === recentKey) return;
    // An ancestor-only folder has no hosts the member may list.
    if (key.startsWith('folder:') && this.folder(key.slice(7))?.ancestorOnly) return;
    if (open && key !== smartRootKey && !this.lists[key]) void this.loadHosts(key);
  }

  /** Opens a host list and waits until its first page has been read. */
  async showHosts(group: string): Promise<void> {
    this.setExpanded(group, true);
    await this.#first.get(group);
  }

  /** Loads the first page of a host list, or with more the next one. */
  loadHosts(group: string, more = false): Promise<void> {
    const p = this.#load(group, more);
    if (!more) this.#first.set(group, p);
    return p;
  }

  async #load(group: string, more: boolean): Promise<void> {
    const list = this.lists[group];
    if (more && (!list || !list.next || list.state === 'loading')) return;
    const cursor = more ? list!.next : null;
    if (!more) this.lists[group] = { hosts: list?.hosts ?? [], next: null, state: 'loading', error: '' };
    else list!.state = 'loading';
    const res = await this.#fetch(group, cursor);
    const cur = this.lists[group];
    if (!cur) return;
    if (!res.ok) {
      cur.state = 'failed';
      cur.error = errorText(res);
      return;
    }
    cur.hosts = more ? [...cur.hosts, ...res.data.hosts] : res.data.hosts;
    cur.next = res.data.next;
    cur.state = 'ready';
  }

  #fetch(group: string, cursor: string | null): Promise<ApiResult<HostPage>> {
    if (group === unfiledKey) return listHosts(this.#api, this.workspace, { unfiled: true }, cursor);
    if (group.startsWith('smart:')) return smartFolderHosts(this.#api, this.workspace, group.slice(6), cursor);
    return listHosts(this.#api, this.workspace, { folder: group.slice(7) }, cursor);
  }

  #flatten(): Row[] {
    const out: Row[] = [];
    const top: Draft[] = [];
    // Shortcuts first, only when they hold something and are not turned off; open unless closed.
    const show = this.#shows();
    for (const [key, label, hosts, on] of [[favoritesKey, 'Favourites', this.favorites, show.favourites], [recentKey, 'Recent', this.recent, show.recent]] as const) {
      if (on && hosts.length > 0) top.push({ key, kind: key, label, level: 1, parentKey: null, expandable: true, expanded: this.expanded[key] ?? true });
    }
    top.push(...this.childFolders(null).map((f) => this.#folderDraft(f, 1, null)));
    top.push({ key: unfiledKey, kind: 'unfiled', label: 'Unfiled', level: 1, parentKey: null, expandable: true, expanded: !!this.expanded[unfiledKey] });
    if (this.smartFolders.length > 0) {
      top.push({ key: smartRootKey, kind: 'smart-root', label: 'Smart folders', level: 1, parentKey: null, expandable: true, expanded: !!this.expanded[smartRootKey] });
    }
    this.#emit(out, top, new Set());
    return out;
  }

  #folderDraft(f: Folder, level: number, parentKey: string | null): Draft {
    const key = folderKey(f.id);
    return { key, kind: 'folder', label: f.name, level, parentKey, expandable: true, expanded: !!this.expanded[key], folder: f };
  }

  /** Appends siblings and, for expanded ones, their children; seen stops cycles. */
  #emit(out: Row[], siblings: Draft[], seen: Set<string>) {
    siblings.forEach((d, i) => {
      out.push({ ...d, posinset: i + 1, setsize: siblings.length });
      if (!d.expanded || seen.has(d.key)) return;
      const next = new Set(seen).add(d.key);
      this.#emit(out, this.#children(d), next);
    });
  }

  #children(d: Draft): Draft[] {
    const level = d.level + 1;
    if (d.kind === 'favorites' || d.kind === 'recent') {
      return (d.kind === 'favorites' ? this.favorites : this.recent).map((h) => ({
        key: hostKey(d.key, h.id), kind: 'host', label: h.name, level, parentKey: d.key, expandable: false, expanded: false, host: h, group: d.key,
      }));
    }
    if (d.kind === 'smart-root') {
      return this.smartFolders.map((s) => {
        const key = smartKey(s.id);
        return { key, kind: 'smart', label: s.name, level, parentKey: d.key, expandable: true, expanded: !!this.expanded[key], smart: s };
      });
    }
    const subfolders = d.kind === 'folder' ? this.childFolders(d.folder!.id).map((f) => this.#folderDraft(f, level, d.key)) : [];
    if (d.folder?.ancestorOnly) return subfolders;
    return [...subfolders, ...this.#hostDrafts(d, level, subfolders.length > 0)];
  }

  #hostDrafts(d: Draft, level: number, hasFolders: boolean): Draft[] {
    const group = d.key;
    const status = (label: string, failed = false): Draft => ({
      key: `status:${group}`, kind: 'status', label, level, parentKey: group, expandable: false, expanded: false, group, failed,
    });
    if (d.smart?.corrupt) return [status('This filter can no longer be read.')];
    const list = this.lists[group];
    if (!list || (list.state === 'loading' && list.hosts.length === 0)) return [status('Loading hosts…')];
    const rows: Draft[] = list.hosts.map((h) => ({
      key: hostKey(group, h.id), kind: 'host', label: h.name, level, parentKey: group, expandable: false, expanded: false, host: h, group,
    }));
    if (list.state === 'failed') rows.push(status(`${list.error} Press Enter to try again.`, true));
    else if (list.next) {
      rows.push({ key: `more:${group}`, kind: 'more', label: list.state === 'loading' ? 'Loading more hosts…' : 'Show more hosts', level, parentKey: group, expandable: false, expanded: false, group });
    } else if (rows.length === 0 && !hasFolders) {
      rows.push(status(d.kind === 'smart' ? 'No hosts match this filter.' : 'No hosts.'));
    }
    return rows;
  }
}
