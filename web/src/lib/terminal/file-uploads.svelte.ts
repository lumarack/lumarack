// The browser's uploads into the host sides of one files pane: at most two
// at a time, each with progress, cancel and retry. What happens to a name
// that exists is the batch's choice, asked once. Nothing is replaced unless
// the user chose so.
import { errorText, type Api } from '../api';
import { freeName, joinPath, listFiles, maxUpload, sftpMkdir, uploadFile, type Conflict } from './files';
import type { HostRef } from './file-side.svelte';

/** A file, or an empty folder (file null), with its names below the target directory. */
export interface Picked {
  path: string[];
  file: File | null;
}

/** The names of one directory: what is there and what this queue writes. */
interface Dir {
  taken: Set<string>;
}

interface Batch {
  host: HostRef;
  dir: string;
  /** Null until a name turned out to exist and the user chose. */
  policy: Conflict | null;
  dirs: Map<string, Promise<Dir | string>>;
}

export type UploadState = 'waiting' | 'running' | 'done' | 'skipped' | 'failed' | 'cancelled';

export interface UploadItem {
  id: number;
  label: string;
  hostName: string;
  state: UploadState;
  sent: number;
  total: number;
  message: string;
}

interface Job {
  item: UploadItem;
  batch: Batch;
  picked: Picked;
  /** Set once the name is decided, so that a retry keeps it. */
  abort: (() => void) | null;
  stopped: boolean;
}

const concurrent = 2;

export class Uploads {
  items = $state<UploadItem[]>([]);
  notice = $state('');
  #jobs = new Map<number, Job>();
  #running = 0;
  #next = 1;
  #gone = false;

  constructor(
    private api: Api,
    private hooks: {
      /** Asks what to do with a name that exists; null means leave the file. */
      choose: (name: string, host: HostRef, dir: string) => Promise<Conflict | null>;
      /** Every upload of the queue ended. */
      idle: (host: HostRef, dir: string) => void;
    },
  ) {}

  get active(): boolean {
    return this.items.some((i) => i.state === 'waiting' || i.state === 'running');
  }

  /** Leaves out what is too large to upload, and says so. */
  fitting(picked: Picked[]): Picked[] {
    this.notice = '';
    return picked.filter((p) => {
      if (!p.file || p.file.size <= maxUpload) return true;
      this.notice = `${p.path.join('/')} is larger than 2 GiB and was not uploaded.`;
      return false;
    });
  }

  add(host: HostRef, dir: string, picked: Picked[], policy: Conflict | null) {
    if (this.#gone) return;
    const batch: Batch = { host, dir, policy, dirs: new Map() };
    for (const p of picked) {
      const label = p.path.join('/') + (p.file ? '' : '/');
      const id = this.#next++;
      this.items.push({ id, label, hostName: host.hostName, state: 'waiting', sent: 0, total: p.file?.size ?? 0, message: '' });
      this.#jobs.set(id, { item: this.items[this.items.length - 1], batch, picked: p, abort: null, stopped: false });
    }
    this.#pump();
  }

  cancel(id: number) {
    const job = this.#jobs.get(id);
    if (!job) return;
    if (job.item.state === 'waiting') {
      job.item.state = 'cancelled';
    } else if (job.item.state === 'running') {
      job.stopped = true;
      job.abort?.();
    }
  }

  cancelAll() {
    // The waiting ones first, so that none starts as a running one ends.
    for (const i of this.items) if (i.state === 'waiting') this.cancel(i.id);
    for (const i of this.items) if (i.state === 'running') this.cancel(i.id);
  }

  host(id: number): HostRef | undefined {
    return this.#jobs.get(id)?.batch.host;
  }

  retry(id: number) {
    const job = this.#jobs.get(id);
    if (!job || (job.item.state !== 'failed' && job.item.state !== 'cancelled')) return;
    job.batch.dirs.clear();
    Object.assign(job.item, { state: 'waiting', sent: 0, message: '' });
    job.stopped = false;
    this.#pump();
  }

  clear() {
    this.notice = '';
    this.items = this.items.filter((i) => {
      if (i.state === 'waiting' || i.state === 'running') return true;
      this.#jobs.delete(i.id);
      return false;
    });
  }

  /** The pane closed: the running uploads stop and the rest are dropped. */
  destroy() {
    this.#gone = true;
    this.cancelAll();
  }

  #pump() {
    while (!this.#gone && this.#running < concurrent) {
      const item = this.items.find((i) => i.state === 'waiting');
      if (!item) break;
      const job = this.#jobs.get(item.id)!;
      job.item = item;
      item.state = 'running';
      this.#running++;
      void this.#run(job).finally(() => {
        this.#running--;
        if (this.#gone) return;
        this.#pump();
        if (this.#running === 0) this.hooks.idle(job.batch.host, job.batch.dir);
      });
    }
  }

  /** The directory of the batch at the given names, made where it is missing. */
  #dir(batch: Batch, names: string[]): Promise<Dir | string> {
    const key = names.join('/');
    let found = batch.dirs.get(key);
    if (found) return found;
    found = (async (): Promise<Dir | string> => {
      const path = names.reduce(joinPath, batch.dir);
      if (names.length > 0) {
        const above = await this.#dir(batch, names.slice(0, -1));
        if (typeof above === 'string') return above;
        const made = await sftpMkdir(this.api, batch.host, names.slice(0, -1).reduce(joinPath, batch.dir), names[names.length - 1]);
        if (made.ok) return { taken: new Set() };
        // Folders merge; a file of that name fails below.
        if (made.code !== 'exists') return errorText(made);
      }
      const res = await listFiles(this.api, batch.host, path);
      if (!res.ok) return errorText(res);
      return { taken: new Set(res.data.entries.map((e) => e.name)) };
    })();
    batch.dirs.set(key, found);
    return found;
  }

  async #run(job: Job): Promise<void> {
    const { item, batch, picked } = job;
    const end = (state: UploadState, message = '') => Object.assign(item, { state, message });
    const stopped = () => this.#gone || job.stopped;
    const folders = picked.file ? picked.path.slice(0, -1) : picked.path;
    const dir = await this.#dir(batch, folders);
    if (stopped()) return void end('cancelled', 'The upload was cancelled.');
    if (typeof dir === 'string') return void end('failed', dir);
    if (!picked.file) return void end('done');

    const file = picked.file;
    const target = folders.reduce(joinPath, batch.dir);
    let name = picked.path[picked.path.length - 1];
    let overwrite = false;
    let exists = dir.taken.has(name);
    for (;;) {
      if (exists) {
        batch.policy ??= await this.hooks.choose(name, batch.host, target);
        if (stopped()) return void end('cancelled', 'The upload was cancelled.');
        if (batch.policy === null || batch.policy === 'skip') return void end('skipped', 'A file with that name exists.');
        if (batch.policy === 'overwrite') overwrite = true;
        else {
          const free = freeName(dir.taken, name);
          if (!free) return void end('failed', 'A file with that name exists.');
          name = free;
        }
      }
      dir.taken.add(name);
      const transfer = uploadFile(this.api, batch.host, target, name, overwrite, file, (sent, total) => Object.assign(item, { sent, total }));
      job.abort = transfer.abort;
      const res = await transfer.done;
      job.abort = null;
      if (res.ok) return void end('done', name === picked.path[picked.path.length - 1] ? '' : `Saved as ${name}.`);
      if (res.code === 'cancelled') return void end('cancelled', res.message);
      // The listing was out of date: the name exists after all.
      if (res.code === 'exists' && !overwrite) {
        exists = true;
        continue;
      }
      return void end('failed', errorText(res));
    }
  }
}
