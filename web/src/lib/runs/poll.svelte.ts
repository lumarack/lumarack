// Follows one run (T9.3c): reads it at once and then every 2 s while it
// runs and the page is visible, one read at a time. A hidden page reads
// nothing and reads once when it shows again. Polling stops by itself when
// the run has ended, or for good on a 403 or 404. Failed reads back off and
// stop after maxFailures in a row (review L4).
import { errorText, type Api } from '../api';
import { getRun, type RunDetail } from './api';

/** How often a running run is read. */
export const runPollMs = 2_000;
/** Failed reads in a row after which polling stops; reads back off (2, 4, 8… s, at most 30 s) before that. */
export const maxFailures = 6;
const maxBackoffMs = 30_000;

export class RunPoll {
  /** The run as last read; null before the first read. */
  detail = $state.raw<RunDetail | null>(null);
  /** Why the last read failed; '' when it worked. */
  error = $state('');

  #api: Api;
  #timer: ReturnType<typeof setInterval> | null = null;
  #inFlight = false;
  #stopped = true;
  #failures = 0;
  #nextAt = 0;
  readonly workspace: string;
  readonly id: string;

  constructor(api: Api, workspace: string, id: string) {
    this.#api = api;
    this.workspace = workspace;
    this.id = id;
  }

  #onVisibility = () => {
    if (!document.hidden) void this.refresh();
  };

  start() {
    this.stop();
    this.#stopped = false;
    void this.refresh();
    this.#failures = 0;
    this.#nextAt = 0;
    this.#timer = setInterval(() => {
      if (!document.hidden && Date.now() >= this.#nextAt) void this.refresh();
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

  /** Reads the run once more, even after it ended (after a cancel). */
  async refresh(force = false): Promise<void> {
    if (this.#inFlight || (this.#stopped && !force)) return;
    this.#inFlight = true;
    try {
      const res = await getRun(this.#api, this.workspace, this.id);
      if (this.#stopped && !force) return;
      if (!res.ok) {
        this.error = errorText(res);
        this.#failures++;
        this.#nextAt = Date.now() + Math.min(runPollMs * 2 ** this.#failures, maxBackoffMs);
        if (res.status === 403 || res.status === 404 || this.#failures >= maxFailures) this.stop();
        return;
      }
      this.#failures = 0;
      this.#nextAt = 0;
      this.detail = res.data;
      this.error = '';
      if (res.data.run.status !== 'running') this.stop();
    } finally {
      this.#inFlight = false;
    }
  }
}
