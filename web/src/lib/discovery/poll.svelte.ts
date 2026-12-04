// Follows one discovery run (T5.3 Decision 8): reads it at once and then
// every 2 s while it runs and the page is visible, one read at a time. A
// hidden page reads nothing and reads once when it shows again. Polling
// stops by itself when the run is no longer running.
import { errorText, type Api } from '../api';
import { getRun, type Run } from './api';

/** How often a running run is read. */
export const runPollMs = 2_000;

export class RunPoll {
  /** The run as last read; null before the first read. */
  run = $state.raw<Run | null>(null);
  /** Why the last read failed; '' when it worked. */
  error = $state('');

  #api: Api;
  #timer: ReturnType<typeof setInterval> | null = null;
  #inFlight = false;
  #stopped = true;
  readonly workspace: string;
  readonly id: string;

  constructor(api: Api, workspace: string, id: string, first: Run | null = null) {
    this.#api = api;
    this.workspace = workspace;
    this.id = id;
    this.run = first;
  }

  get running(): boolean {
    return this.run === null || this.run.status === 'running';
  }

  #onVisibility = () => {
    if (!document.hidden) void this.refresh();
  };

  start() {
    this.stop();
    this.#stopped = false;
    void this.refresh();
    this.#timer = setInterval(() => {
      if (!document.hidden) void this.refresh();
    }, runPollMs);
    document.addEventListener('visibilitychange', this.#onVisibility);
  }

  /** Stops reading; a read in flight is dropped when it answers. */
  stop() {
    this.#stopped = true;
    if (this.#timer !== null) clearInterval(this.#timer);
    this.#timer = null;
    document.removeEventListener('visibilitychange', this.#onVisibility);
  }

  async refresh(): Promise<void> {
    if (this.#inFlight || this.#stopped) return;
    this.#inFlight = true;
    try {
      const res = await getRun(this.#api, this.workspace, this.id);
      if (this.#stopped) return;
      if (!res.ok) {
        this.error = errorText(res);
        // A run that is gone, or a lost permission, will not come back.
        if (res.status === 403 || res.status === 404) this.stop();
        return;
      }
      this.run = res.data;
      this.error = '';
      if (res.data.status !== 'running') this.stop();
    } finally {
      this.#inFlight = false;
    }
  }
}
