// One side of the file view: a directory on a host, or in a folder of this
// computer, with its listing, sorting, marks and cursor. Names are data:
// they are only ever rendered as text.
import { SvelteSet } from 'svelte/reactivity';
import { errorText, type Api, type ApiError, type ApiResult } from '../api';
import type { Environment } from '../types';
import {
  joinPath,
  listFiles,
  listLocal,
  localDelete,
  localMkdir,
  localRename,
  parentOf,
  rowOfEntry,
  sftpDelete,
  sftpMkdir,
  sftpRename,
  type FilesTarget,
  type LocalFolder,
  type Row,
} from './files';

export interface HostRef extends FilesTarget {
  kind: 'host';
  hostName: string;
  environment: Environment | null;
  endpoint: string;
}
export type FolderRef = { kind: 'folder' } & LocalFolder;
export type SideRef = HostRef | FolderRef;

export type SortKey = 'name' | 'size' | 'modified';

/** Whether a row is listed when opened: a folder, a link to one, or one the host did not resolve. */
export const opens = (r: Row) => !r.unsafe && (r.kind === 'dir' || (r.kind === 'link' && (r.targetKind === 'dir' || r.targetKind === '')));
export const isFile = (r: Row) => !r.unsafe && (r.kind === 'file' || (r.kind === 'link' && r.targetKind === 'file'));

export class Side {
  readonly ref: SideRef;
  #api: Api;
  #gen = 0;
  /** The path last asked for, which Retry asks for again. */
  wanted = '';
  /** A host's absolute path; below an opened folder, a relative one ("" is its root). */
  path = $state('');
  listed = $state(false);
  rows = $state.raw<Row[]>([]);
  truncated = $state(false);
  loading = $state(false);
  failure = $state<ApiError | null>(null);
  /** What the last change said, when it did not work. */
  notice = $state('');
  marked = new SvelteSet<string>();
  cursor = $state('');
  sort = $state<{ key: SortKey; asc: boolean }>({ key: 'name', asc: true });
  showHidden = $state(false);

  constructor(api: Api, ref: SideRef) {
    this.#api = api;
    this.ref = $state(ref);
  }

  get label(): string {
    return this.ref.kind === 'host' ? this.ref.hostName : this.ref.name;
  }

  /** The directory for people. */
  get where(): string {
    return this.ref.kind === 'host' ? this.path : this.path ? `${this.ref.name}/${this.path}` : this.ref.name;
  }

  /** What may be acted on: listed, and what the path shows is what is listed. */
  get ready(): boolean {
    return this.listed && !this.loading && !this.failure;
  }

  get atRoot(): boolean {
    return this.path === (this.ref.kind === 'host' ? '/' : '');
  }

  join(name: string): string {
    if (this.ref.kind === 'host') return joinPath(this.path, name);
    return this.path ? `${this.path}/${name}` : name;
  }

  parent(): string {
    if (this.ref.kind === 'host') return parentOf(this.path);
    const at = this.path.lastIndexOf('/');
    return at < 0 ? '' : this.path.slice(0, at);
  }

  get shown(): Row[] {
    const { key, asc } = this.sort;
    const by = (a: Row, b: Row) => {
      if (key === 'size') return a.size - b.size;
      if (key === 'modified') return Date.parse(a.modified) - Date.parse(b.modified) || 0;
      return a.name.localeCompare(b.name, undefined, { numeric: true });
    };
    return this.rows
      .filter((r) => this.showHidden || !r.hidden)
      .sort((a, b) => Number(opens(b)) - Number(opens(a)) || (asc ? by(a, b) : by(b, a)));
  }

  sortBy(key: SortKey) {
    this.sort = { key, asc: this.sort.key === key ? !this.sort.asc : true };
  }

  /** What an action applies to: the marked rows, else the one with the cursor. */
  get targets(): Row[] {
    const shown = this.shown.filter((r) => !r.unsafe);
    const marked = shown.filter((r) => this.marked.has(r.name));
    return marked.length > 0 ? marked : shown.filter((r) => r.name === this.cursor);
  }

  async load(path: string, login?: string): Promise<void> {
    const mine = ++this.#gen;
    const ref = this.ref;
    this.wanted = path;
    this.loading = true;
    let res: ApiResult<{ path: string; rows: Row[]; truncated: boolean }>;
    if (ref.kind === 'host') {
      const got = await listFiles(this.#api, ref, path, login);
      res = got.ok ? { ...got, data: { path: got.data.path, rows: got.data.entries.map(rowOfEntry), truncated: got.data.truncated } } : got;
    } else {
      const got = await listLocal(this.#api, ref.id, path);
      res = got.ok ? { ...got, data: { path, ...got.data } } : got;
    }
    if (mine !== this.#gen) return;
    this.loading = false;
    if (!res.ok) {
      this.failure = res;
      return;
    }
    if (res.data.path !== this.path) {
      this.marked.clear();
      this.cursor = '';
      this.notice = '';
    } else {
      const names = new Set(res.data.rows.map((r) => r.name));
      for (const n of this.marked) if (!names.has(n)) this.marked.delete(n);
    }
    this.path = res.data.path;
    this.rows = res.data.rows;
    this.truncated = res.data.truncated;
    this.listed = true;
    this.failure = null;
  }

  reload = () => this.load(this.listed ? this.path : this.wanted);

  async #change(run: () => Promise<ApiResult<unknown>>): Promise<string> {
    const res = await run();
    return res.ok ? '' : errorText(res);
  }

  /** Makes a folder here; the answer is why not. */
  async mkdir(name: string): Promise<string> {
    const r = this.ref;
    const why = await this.#change(() => (r.kind === 'host' ? sftpMkdir(this.#api, r, this.path, name) : localMkdir(this.#api, r.id, this.path, name)));
    if (!why) await this.reload();
    return why;
  }

  async rename(name: string, to: string): Promise<string> {
    const r = this.ref;
    const why = await this.#change(() => (r.kind === 'host' ? sftpRename(this.#api, r, this.path, name, to) : localRename(this.#api, r.id, this.path, name, to)));
    if (!why) {
      this.cursor = to;
      await this.reload();
    }
    return why;
  }

  /** Deletes the rows one by one and stops at the first that fails. */
  async remove(rows: Row[]): Promise<void> {
    const r = this.ref;
    const dir = this.path;
    this.notice = '';
    for (const row of rows) {
      const recursive = row.kind === 'dir';
      const why = await this.#change(() =>
        r.kind === 'host' ? sftpDelete(this.#api, r, dir, row.name, recursive) : localDelete(this.#api, r.id, dir, row.name, recursive),
      );
      if (why) {
        this.notice = `${row.name}: ${why}`;
        break;
      }
    }
    await this.reload();
  }
}
