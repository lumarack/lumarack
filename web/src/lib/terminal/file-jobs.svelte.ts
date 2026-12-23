// The transfer jobs of one login in one workspace, which the app or server
// runs. The list is polled only while a job waits or runs.
import { errorText, type Api } from '../api';
import type { HostRef } from './file-side.svelte';
import { cancelTransfer, clearTransfers, listTransfers, startTransfer, type FilesTarget, type Job, type TransferRequest } from './files';

const pollMs = 1000;

/** What each job was asked with, so that any pane of the page can ask again. */
type Asked = { target: FilesTarget; body: TransferRequest; writes: HostRef | null };
let asked = new WeakMap<Api, Map<string, Asked>>();

/** Sign-out and Lock: nothing of one login's copies stays in the page. */
export function forgetJobs() {
  asked = new WeakMap();
}

export const isActive = (j: Job) => j.state === 'queued' || j.state === 'running';

export class Jobs {
  list = $state.raw<Job[]>([]);
  error = $state('');
  #timer: ReturnType<typeof setTimeout> | undefined;
  #gen = 0;
  #gone = false;

  constructor(
    private api: Api,
    private workspace: string,
    /** A job ended, so the listings may be out of date. */
    private finished: () => void,
  ) {}

  #requests() {
    let m = asked.get(this.api);
    if (!m) asked.set(this.api, (m = new Map()));
    return m;
  }

  canRetry = (id: string) => this.#requests().has(id);

  async refresh(): Promise<void> {
    const mine = ++this.#gen;
    clearTimeout(this.#timer);
    const res = await listTransfers(this.api, this.workspace);
    if (mine !== this.#gen || this.#gone) return;
    if (res.ok) {
      const waiting = new Set(this.list.filter(isActive).map((j) => j.id));
      this.list = res.data;
      this.error = '';
      if (res.data.some((j) => waiting.has(j.id) && !isActive(j))) this.finished();
    } else if (this.list.length > 0) {
      this.error = errorText(res);
    }
    if (this.list.some(isActive)) this.#timer = setTimeout(() => void this.refresh(), pollMs);
  }

  /** The host a job wrote to; null for this computer. */
  writes = (id: string) => this.#requests().get(id)?.writes ?? null;

  /** What a job copies, and where to. */
  asked = (id: string) => this.#requests().get(id)?.body;

  /** Queues a job; the answer is why not. */
  async start(target: FilesTarget, body: TransferRequest, writes: HostRef | null): Promise<string> {
    const res = await startTransfer(this.api, target, body);
    if (!res.ok) return errorText(res);
    if (this.#gone) return '';
    const job = res.data as { id: string };
    this.#requests().set(job.id, { target: { workspace: target.workspace, hostId: target.hostId, endpointId: target.endpointId }, body, writes });
    await this.refresh();
    // A short job may have ended before the first poll saw it running.
    const now = this.list.find((j) => j.id === job.id);
    if (now && !isActive(now)) this.finished();
    return '';
  }

  async retry(id: string): Promise<void> {
    const r = this.#requests().get(id);
    if (!r) return;
    this.error = await this.start(r.target, r.body, r.writes);
  }

  async cancel(id: string): Promise<void> {
    const res = await cancelTransfer(this.api, this.workspace, id);
    if (!res.ok) this.error = errorText(res);
    await this.refresh();
  }

  async clear(): Promise<void> {
    const res = await clearTransfers(this.api, this.workspace);
    if (!res.ok) this.error = errorText(res);
    await this.refresh();
    for (const id of this.#requests().keys()) if (!this.list.some((j) => j.id === id)) this.#requests().delete(id);
  }

  /** Stops polling; the jobs go on. */
  destroy() {
    this.#gone = true;
    clearTimeout(this.#timer);
  }
}
